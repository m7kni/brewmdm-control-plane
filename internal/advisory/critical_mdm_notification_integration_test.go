package advisory

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
)

func TestCriticalEmailKeepsOnlyMDMAppsEligibleAtTheEvent(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAdvisoryReadSchema(t)
	pool := h.ApplicationPool()
	owner := seedAdvisoryReadSession(ctx, t, h)
	seedAdvisoryReadObservation(ctx, t, h, owner.UserID, "critical-notification-host", "1.0")
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	const bundle = "org.mozilla.firefox"
	seedApp := func(channel, version string) uuid.UUID {
		t.Helper()
		enrolment, command, queue := uuid.New(), uuid.New(), uuid.New()
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation) VALUES($1,'macos','Mac',gen_random_uuid())`, channel)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally)
			VALUES($1,$2,$2,'device','fixture','fixture','a0',true,1)`, enrolment, channel)
		exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstalledApplicationList','fixture',clock_timestamp()+interval '1 hour')`, command, command.String())
		exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'acknowledged')`, queue, enrolment, command)
		exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged','fixture')`, queue, enrolment, command)
		exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES
			($1,$2,'InstalledApplicationList','InstalledApplicationList/InstalledApplicationList/0/Identifier',to_jsonb($3::text),clock_timestamp()),
			($1,$2,'InstalledApplicationList','InstalledApplicationList/InstalledApplicationList/0/ShortVersion',to_jsonb($4::text),clock_timestamp())`, enrolment, command, bundle, version)
		return enrolment
	}
	checkedOut := seedApp("checkout-fixture", "2.5")
	disabled := seedApp("disabled-fixture", "2.5")
	missing := seedApp("inconclusive-fixture", "2.6")
	partial := seedApp("partial-positive-fixture", "2.7")
	assertCurrentApps := func(want int) {
		t.Helper()
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM advisory_current_mdm_apps`).Scan(&count); err != nil || count != want {
			t.Fatalf("current app rows = %d, %v; want %d", count, err, want)
		}
	}
	assertCurrentApps(4)

	cipher := criticalNotificationCipher{}
	publisher, err := notification.NewService(pool, cipher)
	if err != nil {
		t.Fatal(err)
	}
	sink, subscription := uuid.New(), uuid.New()
	exec(`INSERT INTO notification_sinks(id,kind,email_recipient_revision_id,email_recipient_dek_generation,email_recipient_aad_version,email_recipient_nonce,email_recipient_ciphertext,email_recipient_tag,created_by_user_id,created_at)
		VALUES($1,'email',$2,1,1,decode('000000000000000000000000','hex'),decode('01','hex'),decode('00000000000000000000000000000000','hex'),$3,clock_timestamp())`, sink, uuid.New(), owner.UserID)
	exec(`INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at)
		VALUES($1,$2,$3,$4,clock_timestamp())`, subscription, sink, notification.VulnerabilityCriticalFound, owner.UserID)

	appFinding := func(version string) Finding {
		return Finding{AdvisoryID: "CVE-2099-0031", Severity: "CRITICAL", AffectedRange: "[]", Source: "nvd.nist.gov", MappingConfidence: ConfidenceCurated,
			Identity: PackageIdentity{Ecosystem: "CPE", Name: "cpe:2.3:a:mozilla:firefox", Version: version, Target: "macos"}}
	}
	provider := &criticalNotificationProvider{result: ProviderResult{Provider: "multi", State: ProviderAvailable,
		Findings: []Finding{appFinding("2.5"), appFinding("2.6"), appFinding("2.7")}}}
	service := NewService(pool, criticalNotificationMapper{}, provider)
	if err := service.AttachPublisher(publisher); err != nil {
		t.Fatal(err)
	}
	initial, err := service.Refresh(ctx)
	if err != nil || initial.FindingCount != 4 {
		t.Fatalf("initial refresh = %+v, %v; want four positive app findings", initial, err)
	}
	deactivate := func(id uuid.UUID, checkedOut bool) {
		t.Helper()
		exec(`UPDATE mdm_enrolments SET checked_out=$2,enabled=false,topic=NULL,push_magic=NULL,token_hex=NULL,
			token_update_tally=0,updated_at=clock_timestamp() WHERE id=$1`, id, checkedOut)
	}
	deactivate(checkedOut, true)
	deactivate(disabled, false)
	assertCurrentApps(2)

	// Both active assessments are inconclusive. One still supplied a positive;
	// the other has only its retained positive from the first refresh.
	provider.result.Incomplete = map[PackageIdentity]struct{}{appFinding("2.6").Identity: {}, appFinding("2.7").Identity: {}}
	provider.result.Findings = []Finding{appFinding("2.7"), criticalNotificationFinding("CVE-2099-0032", "1.0")}
	raised, err := service.Refresh(ctx)
	if err != nil || raised.FindingCount != 2 {
		t.Fatalf("partial refresh = %+v, %v; want an app and a formula positive", raised, err)
	}
	var event uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT e.id FROM advisory_notification_events e
		JOIN notification_deliveries d ON d.event_record_id=e.id
		WHERE e.refresh_id=$1 AND e.event_type=$2 AND d.subscription_id=$3`, raised.ID, notification.VulnerabilityCriticalFound, subscription).Scan(&event); err != nil {
		t.Fatalf("critical notification not queued: %v", err)
	}

	// Neither current eligibility nor a subsequent refresh may change the
	// counts. The subsequent refresh can prune finding-less assessment rows.
	deactivate(missing, false)
	deactivate(partial, true)
	assertCurrentApps(0)
	provider.result.Incomplete = nil
	provider.result.Findings = nil
	later, err := service.Refresh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var retainedAssessment bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM advisory_package_assessments WHERE refresh_id=$1 AND device_id=$2)`, raised.ID, missing).Scan(&retainedAssessment); err != nil || retainedAssessment {
		t.Fatalf("assessment without a positive after refresh pruning = %t, %v; want it pruned", retainedAssessment, err)
	}
	sender := &criticalNotificationSender{}
	dispatcher, err := notification.NewDispatcher(pool, cipher, notification.WebhookLimits{MaximumBodyBytes: 1, Timeout: time.Second}, sender, email.Address{Address: "sender@example.test"}, "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Dispatch(ctx, outbox.Delivery{Topic: outbox.TopicNotificationDeliveryRequested, NotificationSubscriptionID: subscription.String(), NotificationEventRecordID: event.String()}); err != nil {
		t.Fatalf("dispatch delayed critical notification: %v", err)
	}
	for _, line := range []string{"New critical findings: 1", "Previously open critical findings: 2", "Open critical findings: 3"} {
		if !strings.Contains(sender.message.Text, "\n"+line+"\n") {
			t.Errorf("delayed critical email missing %q; rendered text:\n%s", line, sender.message.Text)
		}
	}

	// A queued historical event can have no recorded counts and no remaining
	// evidence with which to reconstruct them. It is not a zero-finding event.
	legacy := uuid.New()
	exec(`INSERT INTO advisory_notification_events(id,refresh_id,event_type,created_at) VALUES ($1,$2,$3,$4)`, legacy, later.ID, notification.VulnerabilityCriticalFound, later.ProviderAsOf)
	if err := publisher.Publish(ctx, notification.VulnerabilityCriticalFound, legacy.String()); err != nil {
		t.Fatalf("publish historical event: %v", err)
	}
	if err := dispatcher.Dispatch(ctx, outbox.Delivery{
		Topic: outbox.TopicNotificationDeliveryRequested, NotificationSubscriptionID: subscription.String(), NotificationEventRecordID: legacy.String(),
	}); err != nil {
		t.Fatalf("dispatch critical event without recorded counts: %v", err)
	}
	if !strings.Contains(sender.message.Text, "\nCritical finding counts: Not recorded for this event\n") || strings.Contains(sender.message.Text, "\nOpen critical findings: ") {
		t.Fatalf("historical email must report unknown counts, not a number; rendered text:\n%s", sender.message.Text)
	}
}
