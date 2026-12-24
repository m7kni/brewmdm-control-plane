package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

func TestFleetCertificateExpiryNoticeAndRead(t *testing.T) {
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
	credentials := seedAgedConsoleSession(ctx, t, h, time.Minute, 0)
	process := config.Config{PublicOrigin: firstOwnerOrigin, MDM: &config.MDMConfig{}}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	routes, _, err := newMDMDeviceRuntime(process, pool, auth.NewStore(pool), limits)
	if err != nil {
		t.Fatal(err)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "test", Ready: readyStub{}, MDMDevices: routes})
	if err != nil {
		t.Fatal(err)
	}

	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	const channel = "synthetic-fleet-expiry-channel"
	const privateIssuer = "synthetic-private-issuer"
	const privateProfile = "synthetic-private-profile"
	enrolment, report := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,authentication_generation) VALUES($1,'macos','Mac','macOS',gen_random_uuid())`, channel)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex)
 VALUES($1,$2,$2,'device',true,1,'topic','magic','aa')`, enrolment, channel)
	exec(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
 SELECT $1,$2,'{}',sha256('synthetic expiry report'::bytea),authentication_generation FROM mdm_devices WHERE device_channel_id=$3`, report, enrolment, channel)
	seed := func(key, fingerprint string, expiry, observation time.Time) {
		t.Helper()
		exec(`INSERT INTO mdm_device_certificates(enrolment_id,source,item_key,state,issuer,serial_number,not_before,not_after,sha256_fingerprint,declaration_identifier,report_id,observed_at)
 VALUES($1,'declarative',$2,'parsed',$3,'01',$4::timestamptz - interval '100 days',$4,$5,$6,$7,$8)`, enrolment, key, privateIssuer, expiry, fingerprint, privateProfile, report, observation)
		exec(`INSERT INTO mdm_device_certificate_expiry_receipts(enrolment_id,source,item_key,receipt_id,observed_at,last_positive_receipt_id,last_positive_at)
 VALUES($1,'declarative',$2,$3,$4,CASE WHEN $4<$5::timestamptz THEN $3::uuid END,CASE WHEN $4<$5 THEN $4::timestamptz END)`, enrolment, key, uuid.New(), observation, expiry)
	}
	const day = 24 * time.Hour
	warned, fallback, nonCrossing := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	expiry := now.Add(10 * day)
	seed("warning", warned, expiry, now.Add(-day))

	read := func(query string, change func(*http.Request), want int) deviceread.FleetCertificatePage {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, firstOwnerOrigin+"/api/v1/mdm/fleet-certificates"+query, nil)
		csrf := base64.RawURLEncoding.EncodeToString(credentials.CSRFToken)
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(credentials.SessionToken), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		if change != nil {
			change(r)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("fleet read status = %d, want %d: %s", w.Code, want, w.Body.String())
		}
		var page deviceread.FleetCertificatePage
		if want == http.StatusOK {
			if w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "synthetic-private") || strings.Contains(w.Body.String(), channel) {
				t.Fatal("report leaked unmasked data or allows caching")
			}
			if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
				t.Fatal(err)
			}
		}
		return page
	}
	page := read("", nil, http.StatusOK)
	if page.ThresholdDays != 30 || len(page.Items) != 1 || page.Items[0].Fingerprint != warned || page.Items[0].Issuer == nil || page.Items[0].Profile == nil {
		t.Fatalf("default report = %+v", page)
	}
	refs := "&issuer=" + *page.Items[0].Issuer + "&profile=" + *page.Items[0].Profile
	read("", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, http.StatusUnauthorized)
	read("", func(r *http.Request) {
		r.Header.Del("Cookie")
		r.Header.Del("X-CSRF-Token")
	}, http.StatusUnauthorized)
	// The shared agent boundary refuses mixed browser and bearer framing
	// before it checks either credential.
	read("", func(r *http.Request) { r.Header.Set("Authorization", "Bearer synthetic") }, http.StatusBadRequest)
	for _, query := range []string{"?", "?state=", "?issuer=a&issuer=b", "?unexpected=value", "?cursor=%%%"} {
		read(query, nil, http.StatusBadRequest)
	}

	cipher, err := endpointsecret.NewAESGCMCipher(fleetFixtureDEK{}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const destination = "expiry-alerts@example.test"
	sink, subscription, revision := uuid.New(), uuid.New(), uuid.New()
	sealed, err := cipher.Seal(ctx, revision.String(), []byte(destination))
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO notification_sinks(id,kind,email_recipient_revision_id,email_recipient_dek_generation,email_recipient_aad_version,email_recipient_nonce,email_recipient_ciphertext,email_recipient_tag,created_by_user_id,created_at)
 VALUES($1,'email',$2,$3,$4,$5,$6,$7,$8,clock_timestamp())`, sink, revision, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag, owner.UserID)
	exec(`INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,$3,$4,clock_timestamp())`, subscription, sink, string(notification.MDMDeviceCertificateExpiry), owner.UserID)
	publisher, err := notification.NewPublisher(pool)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := &fleetFixturePublisher{Publisher: publisher}
	// No TLS probe or remote integration is needed by this maintenance fixture.
	process.PublicOrigin = ""
	newRunner := func() *periodicMDMMaintenanceRunner {
		t.Helper()
		runner, err := newMDMMaintenanceRuntime(process, pool, audit.NewPostgresAppender(), nil, wrapped, nil)
		if err != nil {
			t.Fatal(err)
		}
		return runner.(*periodicMDMMaintenanceRunner)
	}
	runner := newRunner()
	setThreshold := func(value string, revision int64) {
		t.Helper()
		if _, err := runtimeSettingsSource(pool).Update(ctx, owner, "mdm.inventory.certificateExpiryThresholdDays", json.RawMessage(value), revision); err != nil {
			t.Fatal(err)
		}
	}
	assertClaims := func(want int) {
		t.Helper()
		var claims, deliveries, dest int
		if err := pool.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM mdm_device_certificate_expiry_alarms WHERE enrolment_id=$1),
 (SELECT count(*) FROM notification_deliveries d JOIN outbox_events o ON o.id=d.outbox_event_id WHERE d.subscription_id=$2),
 (SELECT count(*) FROM notification_deliveries WHERE subscription_id=$2)`, enrolment, subscription).Scan(&claims, &deliveries, &dest); err != nil || claims != want || deliveries != want || dest != want {
			t.Fatalf("claims, durable outbox deliveries and authorised destination = %d,%d,%d; want %d each, err=%v", claims, deliveries, dest, want, err)
		}
	}
	setThreshold("5", 0)
	if got := read("?state=valid"+refs, nil, http.StatusOK); got.ThresholdDays != 5 || len(got.Items) != 1 || got.Items[0].Fingerprint != warned {
		t.Fatalf("saved threshold and filters: %+v", got)
	}
	if err := runner.sweep(ctx); err != nil {
		t.Fatal(err)
	}
	assertClaims(0)
	setThreshold("15", 1)
	wrapped.fail = true
	if err := runner.sweep(ctx); !errors.Is(err, errFleetFixturePublish) {
		t.Fatalf("publisher failure was not propagated: %v", err)
	}
	assertClaims(0)
	wrapped.fail = false
	if err := runner.sweep(ctx); err != nil {
		t.Fatal(err)
	}
	assertClaims(1)

	// Replacing the positive receipt, changing the threshold and creating a
	// fresh maintenance runner must not turn the same certificate into a retry.
	exec(`UPDATE mdm_device_certificate_expiry_receipts SET receipt_id=$2,observed_at=$3,last_positive_receipt_id=$2,last_positive_at=$3 WHERE enrolment_id=$1 AND item_key='warning'`, enrolment, uuid.New(), now)
	setThreshold("30", 2)
	if err := newRunner().sweep(ctx); err != nil {
		t.Fatal(err)
	}
	assertClaims(1)

	seed("expired-after-observation", fallback, now.Add(-day), now.Add(-2*day))
	seed("already-expired", nonCrossing, now.Add(-day), now)
	// A busy device channel defers a claim to a later maintenance pass.
	held, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Rollback(ctx) }()
	if err := mdmboundary.LockDeviceChannel(ctx, held, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := credentialalarm.ReportFleetCertificateExpiry(ctx, pool, runtimeSettingsSource(pool), runtimesettings.CertificateExpiryThreshold, publisher); err != nil {
		t.Fatal(err)
	}
	assertClaims(1)
	if err := held.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := newRunner().sweep(ctx); err != nil {
		t.Fatal(err)
	}
	assertClaims(2)
	seed("about-to-stale", strings.Repeat("d", 64), expiry, now)
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel)
	if err := newRunner().sweep(ctx); err != nil {
		t.Fatal(err)
	}
	assertClaims(2)
	if got := read("", nil, http.StatusOK); len(got.Items) != 0 {
		t.Fatalf("superseded receipt returned: %+v", got)
	}

	sender := &fleetFixtureSender{}
	dispatcher, err := notification.NewDispatcher(pool, cipher, notification.WebhookLimits{MaximumBodyBytes: 64 << 10, Timeout: time.Second}, sender, email.Address{Address: "sender@example.test"}, firstOwnerOrigin)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct{ fingerprint, transition, message string }{
		{warned, "expiring", "Expiry warning window reached"},
		{fallback, "expired", "Condition: Expired"},
	} {
		var id, outboxID, transition string
		if err := pool.QueryRow(ctx, `SELECT a.id::text,o.id::text,a.transition
 FROM mdm_device_certificate_expiry_alarms a JOIN notification_deliveries d ON a.id=d.event_record_id
 JOIN outbox_events o ON o.id=d.outbox_event_id
 WHERE (a.enrolment_id,a.fingerprint,d.subscription_id)=($1,$2,$3)`, enrolment, item.fingerprint, subscription).Scan(&id, &outboxID, &transition); err != nil || transition != item.transition {
			t.Fatalf("claim state = %q, want %q: %v", transition, item.transition, err)
		}
		if err := dispatcher.Dispatch(ctx, outbox.Delivery{ID: outboxID, Topic: outbox.TopicNotificationDeliveryRequested, NotificationSubscriptionID: subscription.String(), NotificationEventRecordID: id, Attempts: 1}); err != nil {
			t.Fatal(err)
		}
		msg := sender.last
		if len(msg.To) != 1 || msg.To[0] != destination || !strings.Contains(msg.Text, item.message) || !strings.Contains(msg.Text, firstOwnerOrigin+"/devices/certificates") || !strings.Contains(msg.Text, "Certificate expiry:") {
			t.Fatal("notification omitted its authorised destination, condition, expiry or report link")
		}
		for _, private := range []string{id, enrolment.String(), item.fingerprint, privateIssuer, privateProfile, channel} {
			if strings.Contains(msg.Text, private) || strings.Contains(msg.HTML, private) {
				t.Fatal("notification leaked an identifier or inventory value")
			}
		}
	}
	if sender.count != 2 {
		t.Fatalf("sent %d notices, want one for each cert that crossed", sender.count)
	}
	actor, err := auth.NewStore(pool).AuthorizeSession(ctx, credentials.SessionToken, credentials.CSRFToken, auth.GeneralSession)
	if err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, actor.ID)
	read("", nil, http.StatusUnauthorized)
}

var errFleetFixturePublish = errors.New("synthetic notification admission refusal")

type fleetFixturePublisher struct {
	credentialalarm.Publisher
	fail bool
}

func (p *fleetFixturePublisher) PublishInTx(ctx context.Context, tx pgx.Tx, event notification.EventType, id string) error {
	if err := p.Publisher.PublishInTx(ctx, tx, event, id); err != nil {
		return err
	}
	if p.fail && event == notification.MDMDeviceCertificateExpiry {
		return errFleetFixturePublish
	}
	return nil
}

type fleetFixtureDEK struct{}

func (fleetFixtureDEK) WithDEK(_ context.Context, work func([]byte) error) error {
	return work(make([]byte, 32))
}

type fleetFixtureSender struct {
	count int
	last  email.Message
}

func (s *fleetFixtureSender) Send(_ context.Context, msg email.Message) (email.Receipt, error) {
	s.count++
	s.last = msg
	return email.Receipt{Queued: msg.To}, nil
}
