package notification

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

func TestCatalogueMatchesClosedProducers(t *testing.T) {
	terminal, ok := notificationEventForAudit("operation.target.terminal", "failed")
	if !ok {
		t.Fatal("failed terminal audit has no notification producer")
	}
	refusal, ok := notificationEventForAudit("mdm.filevault.rotation-failed", "command_failed")
	if !ok {
		t.Fatal("device refusal audit has no notification producer")
	}
	completed, ok := notificationEventForAudit("operation.target.terminal", "succeeded")
	if !ok || completed != OperationCompleted {
		t.Fatalf("succeeded terminal audit maps to %q ok=%t", completed, ok)
	}
	producible := map[EventType]struct{}{terminal: {}, refusal: {}, completed: {}}
	for _, event := range auditBridgeEventMappings {
		producible[event] = struct{}{}
	}
	// Advisory health owns these two direct publication sites. They use the
	// closed Publisher seam instead of manufacturing unrelated audit events.
	producible[MDMADEDeviceSyncFailed] = struct{}{}
	producible[AdvisoryProviderFailed] = struct{}{}
	producible[AdvisoryProviderStale] = struct{}{}
	producible[VulnerabilityCriticalFound] = struct{}{}
	producible[VulnerabilityRemediationOverdue] = struct{}{}
	producible[VulnerabilityRiskExpired] = struct{}{}
	// Device groups publish membership changes directly from the revision
	// write, in the same transaction.
	producible[GroupMemberJoined] = struct{}{}
	producible[GroupMemberLeft] = struct{}{}
	// The MDM command queue publishes command outcomes from the result
	// transaction that makes the command terminal.
	producible[MDMCommandCompleted] = struct{}{}
	producible[MDMCommandFailed] = struct{}{}
	// The fleet certificate sweep publishes when it claims an expiry alarm.
	producible[MDMDeviceCertificateExpiry] = struct{}{}
	// The enrolment issuer store publishes when the operator's CA stops
	// issuing, and for each certificate that has to be revoked there.
	producible[MDMEnrolmentIssuerUnavailable] = struct{}{}
	producible[MDMEnrolmentIssuerRevocationDue] = struct{}{}
	// The purchasing expiry sweep publishes when it claims a warranty or lease alarm.
	producible[DeviceWarrantyEnding] = struct{}{}
	producible[DeviceLeaseEnding] = struct{}{}
	// Software catalogue requests and delivery lifecycle publish directly.
	producible[CatalogueRequestAwaitingApproval] = struct{}{}
	producible[CatalogueDeliveryFailed] = struct{}{}
	producible[CatalogueRetryExhausted] = struct{}{}
	// The migration wave sweep publishes when it stores a wave's notice.
	producible[MigrationWaveDevicesFailed] = struct{}{}
	producible[MigrationWaveFinished] = struct{}{}
	assertSameEventSets(t, cataloguedEvents, producible)
}

func TestSubscribeRejectsProducerlessEvents(t *testing.T) {
	for _, event := range []EventType{
		"campaign.completed",
		"policy.activation-failed",
		"endpoint.out-of-conformance",
		"endpoint-update.rollout-halted",
		"endpoint-update.ring-promoted",
	} {
		t.Run(string(event), func(t *testing.T) {
			_, err := (&Service{}).Subscribe(context.Background(), auth.Session{}, SubscriptionInput{
				SinkID:    uuid.NewString(),
				EventType: event,
			})
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Subscribe() error = %v, want %v", err, ErrInvalid)
			}
		})
	}
}

func TestCatalogueIncludesSoftwareDeliveryEvents(t *testing.T) {
	for _, event := range []EventType{
		"catalogue.request-awaiting-approval",
		"catalogue.delivery-failed",
		"catalogue.retry-exhausted",
	} {
		if !KnownEvent(event) {
			t.Errorf("KnownEvent(%q) = false, want true", event)
		}
	}
}

func assertSameEventSets(t *testing.T, got, want map[EventType]struct{}) {
	t.Helper()
	for event := range got {
		if _, ok := want[event]; !ok {
			t.Errorf("catalogue contains %q without a closed producer", event)
		}
	}
	for event := range want {
		if _, ok := got[event]; !ok {
			t.Errorf("closed producer emits %q but the catalogue omits it", event)
		}
	}
}
