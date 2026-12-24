package main

import (
	"context"
	"crypto/rand"
	"errors"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// A pass publishes while it holds its devices' channel locks, so it takes the
// same number of statements for any number of certificates and of group-scoped
// subscriptions that do not cover them.
func TestCertificateExpiryPassTakesAFixedNumberOfStatements(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	statements := func(devices, subscriptions int) int64 {
		t.Helper()
		h := startLedgerSchemaHarness(t)
		exec := func(sql string, args ...any) {
			t.Helper()
			if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
				t.Fatal(err)
			}
		}
		owner := seedAuditStreamOwner(ctx, t, h)
		// Half of the devices report a certificate and half hold one the server
		// issued, each inside the warning window.
		exec(`CREATE TABLE zz_fleet AS SELECT n,'synthetic-pass-'||n AS channel,gen_random_uuid() AS enrolment,gen_random_uuid() AS report,
			sha256(convert_to('challenge'||n,'UTF8')) AS challenge,sha256(convert_to('certificate'||n,'UTF8')) AS certificate FROM generate_series(1,$1::int) n`, devices)
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,authentication_generation) SELECT channel,'macos','Mac','macOS',gen_random_uuid() FROM zz_fleet`)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) SELECT enrolment,channel,channel,'device',true,1,'topic','magic','aa' FROM zz_fleet`)
		exec(`INSERT INTO mdm_scep_challenges(digest,expires_at) SELECT challenge,clock_timestamp()+interval '1 hour' FROM zz_fleet WHERE n%2=0`)
		exec(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) SELECT challenge,8191 FROM zz_fleet WHERE n%2=0`)
		exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) SELECT certificate,certificate,clock_timestamp()+interval '10 days',channel FROM zz_fleet WHERE n%2=0`)
		exec(`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) SELECT certificate,challenge FROM zz_fleet WHERE n%2=0`)
		exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) SELECT channel,certificate FROM zz_fleet WHERE n%2=0`)
		exec(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
			SELECT f.report,f.enrolment,'{}',f.certificate,d.authentication_generation FROM zz_fleet f JOIN mdm_devices d ON d.device_channel_id=f.channel WHERE f.n%2=1`)
		exec(`INSERT INTO mdm_device_certificates(enrolment_id,source,item_key,state,issuer,serial_number,not_before,not_after,sha256_fingerprint,declaration_identifier,report_id,observed_at)
			SELECT enrolment,'declarative','k','parsed','synthetic','01',clock_timestamp()-interval '100 days',clock_timestamp()+interval '10 days',encode(certificate,'hex'),'synthetic',report,clock_timestamp() FROM zz_fleet WHERE n%2=1`)
		exec(`INSERT INTO mdm_device_certificate_expiry_receipts(enrolment_id,source,item_key,receipt_id,observed_at,last_positive_receipt_id,last_positive_at)
			SELECT enrolment,'declarative','k',report,at,report,at FROM zz_fleet,(SELECT clock_timestamp() AS at) now WHERE n%2=1`)
		// Group-scoped subscriptions whose group holds none of these devices.
		for i := range subscriptions {
			group, sink := uuid.New(), uuid.New()
			name := "synthetic-empty-" + strconv.Itoa(i)
			exec(`WITH named AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$3,1,$2,clock_timestamp(),clock_timestamp()))
				INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$3,sha256('synthetic'),$2,clock_timestamp())`, group, owner.UserID, name)
			exec(`INSERT INTO notification_sinks(id,kind,email_recipient_revision_id,email_recipient_dek_generation,email_recipient_aad_version,email_recipient_nonce,email_recipient_ciphertext,email_recipient_tag,created_by_user_id,created_at)
				VALUES($1,'email',gen_random_uuid(),1,1,decode(repeat('00',12),'hex'),'\x00',decode(repeat('00',16),'hex'),$2,clock_timestamp())`, sink, owner.UserID)
			exec(`WITH scoped AS (INSERT INTO notification_subscriptions(id,sink_id,event_type,group_scoped,created_by_user_id,created_at) VALUES(gen_random_uuid(),$1,$2,true,$3,clock_timestamp()) RETURNING id)
				INSERT INTO notification_subscription_groups(subscription_id,group_id) SELECT id,$4 FROM scoped`, sink, string(notification.MDMDeviceCertificateExpiry), owner.UserID, group)
		}
		exec(`ANALYZE`)
		counter := &statementCounter{}
		config := h.ApplicationPool().Config()
		config.ConnConfig.Tracer = counter
		pool, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		publisher, err := notification.NewPublisher(pool)
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		count, err := credentialalarm.ReportDeviceCertificateExpiry(ctx, pool, runtimeSettingsSource(pool), runtimesettings.CertificateExpiryThreshold, publisher)
		if err != nil || count != devices {
			t.Fatalf("pass recorded %d alerts, want %d: %v", count, devices, err)
		}
		t.Logf("%d certificates, %d scoped subscriptions: %d statements in %s", devices, subscriptions, counter.total.Load(), time.Since(started))
		return counter.total.Load()
	}
	small, large := statements(2, 1), statements(1024, 20)
	if small != large {
		t.Fatalf("statements = %d for 2 certificates and %d for 1024; want the same", small, large)
	}
}

type statementCounter struct{ total atomic.Int64 }

func (c *statementCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	c.total.Add(1)
	return ctx
}

func (*statementCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestCertificatesExpiringTogetherSendOneNotification(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	owner := seedAuditStreamOwner(ctx, t, h)
	cipher, err := endpointsecret.NewAESGCMCipher(fleetFixtureDEK{}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// A sink takes one subscription an event, so each subscription has its own.
	newSink := func() uuid.UUID {
		t.Helper()
		sink, revision := uuid.New(), uuid.New()
		sealed, err := cipher.Seal(ctx, revision.String(), []byte("expiry-alerts@example.test"))
		if err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO notification_sinks(id,kind,email_recipient_revision_id,email_recipient_dek_generation,email_recipient_aad_version,email_recipient_nonce,email_recipient_ciphertext,email_recipient_tag,created_by_user_id,created_at)
 VALUES($1,'email',$2,$3,$4,$5,$6,$7,$8,clock_timestamp())`, sink, revision, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag, owner.UserID)
		return sink
	}
	subscription := uuid.New()
	exec(`INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,$3,$4,clock_timestamp())`, subscription, newSink(), string(notification.MDMDeviceCertificateExpiry), owner.UserID)

	// Three devices, each with one certificate inside the warning window.
	enrolments := make([]uuid.UUID, 3)
	for i := range enrolments {
		enrolment, report, channel := uuid.New(), uuid.New(), "synthetic-summary-"+uuid.NewString()
		enrolments[i] = enrolment
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,authentication_generation) VALUES($1,'macos','Mac','macOS',gen_random_uuid())`, channel)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex)
 VALUES($1,$2,$2,'device',true,1,'topic','magic','aa')`, enrolment, channel)
		exec(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
 SELECT $1,$2,'{}',sha256(convert_to($3,'UTF8')),authentication_generation FROM mdm_devices WHERE device_channel_id=$3`, report, enrolment, channel)
		exec(`INSERT INTO mdm_device_certificates(enrolment_id,source,item_key,state,issuer,serial_number,not_before,not_after,sha256_fingerprint,declaration_identifier,report_id,observed_at)
 VALUES($1,'declarative','summary','parsed','synthetic','01',clock_timestamp()-interval '100 days',clock_timestamp()+interval '10 days',$2,'synthetic',$3,clock_timestamp())`, enrolment, strings.Repeat(string(rune('a'+i)), 64), report)
		receipt := uuid.New()
		exec(`INSERT INTO mdm_device_certificate_expiry_receipts(enrolment_id,source,item_key,receipt_id,observed_at,last_positive_receipt_id,last_positive_at)
 VALUES($1,'declarative','summary',$2,now(),$2,now())`, enrolment, receipt)
	}

	// A subscription scoped to a group receives the notification when any
	// device in it is in the group, whichever the notification names.
	group, scoped := uuid.New(), uuid.New()
	exec(`WITH named AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'synthetic',1,$2,clock_timestamp(),clock_timestamp()))
 INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'synthetic',sha256('synthetic'),$2,clock_timestamp())`, group, owner.UserID)
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2),($1,1,$3)`, group, enrolments[1], enrolments[2])
	exec(`INSERT INTO notification_subscriptions(id,sink_id,event_type,group_scoped,created_by_user_id,created_at) VALUES($1,$2,$3,true,$4,clock_timestamp())`, scoped, newSink(), string(notification.MDMDeviceCertificateExpiry), owner.UserID)
	exec(`INSERT INTO notification_subscription_groups(subscription_id,group_id) VALUES($1,$2)`, scoped, group)

	publisher, err := notification.NewPublisher(pool)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, pool, audit.NewPostgresAppender(), nil, publisher, nil)
	if err != nil {
		t.Fatal(err)
	}
	// A refused notification records no alert, so the next pass sends it.
	refused := &fleetFixturePublisher{Publisher: publisher, fail: true}
	if _, err := credentialalarm.ReportDeviceCertificateExpiry(ctx, pool, runtimeSettingsSource(pool), runtimesettings.CertificateExpiryThreshold, refused); !errors.Is(err, errFleetFixturePublish) {
		t.Fatalf("publisher failure was not propagated: %v", err)
	}
	var kept int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_device_certificate_expiry_alarms)+(SELECT count(*) FROM notification_deliveries)`).Scan(&kept); err != nil || kept != 0 {
		t.Fatalf("a refused notification left %d alerts and deliveries, err=%v", kept, err)
	}
	for range 2 {
		if err := runner.(*periodicMDMMaintenanceRunner).sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var claims, deliveries, scopedDeliveries int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_device_certificate_expiry_alarms),
 (SELECT count(*) FROM notification_deliveries WHERE subscription_id=$1),
 (SELECT count(*) FROM notification_deliveries WHERE subscription_id=$2)`, subscription, scoped).Scan(&claims, &deliveries, &scopedDeliveries); err != nil {
		t.Fatal(err)
	}
	if claims != 3 || deliveries != 1 || scopedDeliveries != 1 {
		t.Fatalf("alerts = %d, notifications = %d, to the group = %d; want 3 alerts and one notification each", claims, deliveries, scopedDeliveries)
	}

	sender := &fleetFixtureSender{}
	dispatcher, err := notification.NewDispatcher(pool, cipher, notification.WebhookLimits{MaximumBodyBytes: 64 << 10, Timeout: time.Second}, sender, email.Address{Address: "sender@example.test"}, firstOwnerOrigin)
	if err != nil {
		t.Fatal(err)
	}
	var record, outboxID string
	if err := pool.QueryRow(ctx, `SELECT d.event_record_id::text,o.id::text FROM notification_deliveries d JOIN outbox_events o ON o.id=d.outbox_event_id WHERE d.subscription_id=$1`, subscription).Scan(&record, &outboxID); err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Dispatch(ctx, outbox.Delivery{ID: outboxID, Topic: outbox.TopicNotificationDeliveryRequested, NotificationSubscriptionID: subscription.String(), NotificationEventRecordID: record, Attempts: 1}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Certificates: 3", firstOwnerOrigin + "/devices/certificates"} {
		if !strings.Contains(sender.last.Text, want) {
			t.Fatalf("notification omitted %q:\n%s", want, sender.last.Text)
		}
	}
	if !strings.Contains(sender.last.HTML, "3 device certificates need attention") {
		t.Fatal("notification title does not give the count")
	}
	// The group's subscription counts the certificates in its groups only.
	if err := pool.QueryRow(ctx, `SELECT d.event_record_id::text,o.id::text FROM notification_deliveries d JOIN outbox_events o ON o.id=d.outbox_event_id WHERE d.subscription_id=$1`, scoped).Scan(&record, &outboxID); err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Dispatch(ctx, outbox.Delivery{ID: outboxID, Topic: outbox.TopicNotificationDeliveryRequested, NotificationSubscriptionID: scoped.String(), NotificationEventRecordID: record, Attempts: 1}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sender.last.Text, "Certificates in your groups: 2") || strings.Contains(sender.last.Text, "Certificates: 3") {
		t.Fatalf("group notification counts beyond its groups:\n%s", sender.last.Text)
	}
}
