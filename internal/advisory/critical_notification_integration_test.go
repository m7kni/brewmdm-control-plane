package advisory

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
)

func TestCriticalNotificationCountsNewAndRetainedFindingsAtEventTime(t *testing.T) {
	t.Parallel()
	const (
		retainedID    = "CVE-2099-0011"
		newID         = "CVE-2099-0012"
		acceptedID    = "CVE-2099-0013"
		acceptedNewID = "CVE-2099-0014"
	)
	ctx := t.Context()
	harness := startAdvisoryReadSchema(t)
	pool := harness.ApplicationPool()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "retained-fixture", "1.0")
	multiVersionDevice, _ := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "multi-version-fixture", "2.0")
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE device_homebrew_inventory_current_packages SET facts='{"installed":[{"version":"2.0"},{"version":"2.1"},{"version":"2.2"}]}' WHERE device_id=$1`, multiVersionDevice)
	accept := func(advisoryID string) {
		t.Helper()
		exec(`INSERT INTO advisory_risk_acceptances (id,advisory_id,reason,accepted_at,expires_at)
			VALUES ($1,$2,'Synthetic acceptance',statement_timestamp(),statement_timestamp()+interval '1 hour')`, uuid.New(), advisoryID)
	}
	accept(acceptedID)
	accept(acceptedNewID)

	const recipient = "operator@example.test"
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

	provider := &criticalNotificationProvider{result: ProviderResult{Provider: "osv", State: ProviderAvailable}}
	service := NewService(pool, criticalNotificationMapper{}, provider)
	if err := service.AttachPublisher(publisher); err != nil {
		t.Fatal(err)
	}
	refresh := func(findings []Finding, incomplete ...string) RefreshReceipt {
		t.Helper()
		provider.result.Findings = findings
		provider.result.Incomplete = make(map[PackageIdentity]struct{})
		for _, version := range incomplete {
			provider.result.Incomplete[criticalNotificationIdentity(version)] = struct{}{}
		}
		receipt, err := service.Refresh(ctx)
		if err != nil {
			t.Fatalf("refresh: %v", err)
		}
		return receipt
	}
	refresh([]Finding{criticalNotificationFinding(retainedID, "1.0"), criticalNotificationFinding(acceptedID, "1.0")})
	findings := []Finding{
		criticalNotificationFinding(newID, "2.0"), criticalNotificationFinding(newID, "2.1"), criticalNotificationFinding(newID, "2.2"),
		criticalNotificationFinding(acceptedNewID, "2.0"), criticalNotificationFinding(acceptedNewID, "2.1"),
	}
	partial := refresh(findings, "1.0", "2.0")
	var eventID uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT id FROM advisory_notification_events WHERE refresh_id=$1 AND event_type=$2`, partial.ID, notification.VulnerabilityCriticalFound).Scan(&eventID); err != nil {
		t.Fatalf("partial refresh did not raise a critical event: %v", err)
	}
	if err := publisher.Publish(ctx, notification.VulnerabilityCriticalFound, eventID.String()); err != nil {
		t.Fatalf("republish same event: %v", err)
	}
	var intents int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries delivery
		JOIN outbox_events queued ON queued.id=delivery.outbox_event_id
		WHERE delivery.event_record_id=$1 AND delivery.subscription_id=$2 AND queued.topic='notification.delivery-requested'`, eventID, subscription).Scan(&intents); err != nil || intents != 1 {
		t.Fatalf("delivery intents for the partial refresh: got %d, want 1 (err=%v)", intents, err)
	}

	// Before delivery, a complete refresh clears the retained finding and
	// sees the same positives again. Neither it nor a later acceptance may
	// change the earlier email or make the same critical finding alert again.
	later := refresh(findings)
	accept(newID)
	var repeats int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM advisory_notification_events WHERE refresh_id=$1 AND event_type=$2`, later.ID, notification.VulnerabilityCriticalFound).Scan(&repeats); err != nil {
		t.Fatal(err)
	}
	if repeats != 0 {
		t.Errorf("critical events on unchanged positives: got %d, want 0", repeats)
	}

	sender := &criticalNotificationSender{}
	dispatcher, err := notification.NewDispatcher(pool, cipher, notification.WebhookLimits{MaximumBodyBytes: 1, Timeout: time.Second}, sender, email.Address{Address: "sender@example.test"}, "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Dispatch(ctx, outbox.Delivery{
		Topic: outbox.TopicNotificationDeliveryRequested, NotificationSubscriptionID: subscription.String(), NotificationEventRecordID: eventID.String(),
	}); err != nil {
		t.Fatalf("dispatch to synthetic subscription: %v", err)
	}
	if len(sender.message.To) != 1 || sender.message.To[0] != recipient {
		t.Fatal("message not addressed to the synthetic subscriber")
	}
	for _, line := range []string{"New critical findings: 1", "Previously open critical findings: 1", "Open critical findings: 2"} {
		if !strings.Contains(sender.message.Text, "\n"+line+"\n") {
			t.Errorf("critical email missing %q; rendered text:\n%s", line, sender.message.Text)
		}
	}
}

type criticalNotificationProvider struct{ result ProviderResult }

func (provider *criticalNotificationProvider) Query(context.Context, []MappedPackage) (ProviderResult, error) {
	return provider.result, nil
}

type criticalNotificationMapper struct{}

func (criticalNotificationMapper) Map(pkg HomebrewPackage) Mapping {
	return Mapping{Status: MappingMapped, Identity: criticalNotificationIdentity(pkg.Version), Confidence: ConfidenceCurated, Provenance: "fixture", CatalogueVersion: "fixture"}
}

func criticalNotificationIdentity(version string) PackageIdentity {
	return PackageIdentity{Ecosystem: "OSS-Fuzz", Name: "curl", Version: version}
}

func criticalNotificationFinding(id, version string) Finding {
	return Finding{AdvisoryID: id, Severity: "CRITICAL", AffectedRange: "[]", Source: "osv.dev", Identity: criticalNotificationIdentity(version), MappingConfidence: ConfidenceCurated}
}

type criticalNotificationCipher struct{ advisoryNotificationCipher }

func (criticalNotificationCipher) Open(context.Context, string, endpointsecret.SealedValue) ([]byte, error) {
	return []byte("operator@example.test"), nil
}

type criticalNotificationSender struct{ message email.Message }

func (sender *criticalNotificationSender) Send(_ context.Context, message email.Message) (email.Receipt, error) {
	sender.message = message
	return email.Receipt{Queued: message.To}, nil
}
