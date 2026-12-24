package tap

import (
	"context"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Regression for #1417: tap operation start locked the device key and session
// (and later the endpoint) before policy_state, while the agent's policy fetch
// takes policy_state and then the endpoint, key and session. Start is paused
// with its device rows locked; the fetch then waits on it, and on release the
// old order makes Start wait for the fetch's policy_state: PostgreSQL 40P01.
func TestTapStartTakesPolicyStateBeforeDeviceRowsAgainstPolicyFetch(t *testing.T) {
	ctx := context.Background()
	harness := startTapSchema(t)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin='https://control.example.test' WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	ownerID, ownerSessionID := seedTapOwner(ctx, t, harness)
	endpointID, keyID, deviceSessionID := seedTapEndpoint(ctx, t, harness, ownerID)
	material := sha256.Sum256([]byte("tap lock order policy wrapping material"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	if err != nil {
		t.Fatal(err)
	}
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	input, err := policy.NewAuthoringInput(open, open)
	if err != nil {
		t.Fatal(err)
	}
	activation, err := policy.NewActivationRequest(ownerID, ownerSessionID, 0, endpoint.IdempotencyDigest(testDigest("tap-lock-order-activation")), endpoint.RequestFingerprint(testDigest("tap-lock-order-activation-fingerprint")), input)
	if err != nil {
		t.Fatal(err)
	}
	// A real signed baseline: the fetch must succeed on its own, so the only
	// thing the race can change is the lock order.
	if receipt, err := policy.NewService(harness.ApplicationPool(), keys, audit.NewPostgresAppender()).Activate(ctx, activation); err != nil || receipt.Revision != 1 {
		t.Fatalf("activate policy = %#v, %v", receipt, err)
	}
	auditRecorder, err := NewPostgresAuditRecorder(audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(harness.ApplicationPool(), auditRecorder, 16)
	if _, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: ownerSessionID,
		IdempotencyDigest: testDigest("tap-lock-order-idempotency"), RequestFingerprint: testDigest("tap-lock-order-fingerprint"),
		TapName: "owner/tools", GitRemoteURL: "https://git.example.com/owner/tools.git", TargetEndpointIDs: []string{endpointID},
	}); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	binding := DeviceBinding{EndpointID: endpointID, KeyID: keyID, SessionID: deviceSessionID}
	offer, err := store.NextOffer(ctx, binding)
	if err != nil {
		t.Fatalf("NextOffer() error = %v", err)
	}
	ack := protocol.OperationAcknowledgementRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: encodeDigest(testDigest("tap-lock-order-journal")), AcknowledgedAt: 1}
	if _, err := store.Acknowledge(ctx, binding, ack); err != nil {
		t.Fatalf("Acknowledge() error = %v", err)
	}
	start := protocol.OperationStartRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: ack.JournalDigest, PolicyIdentity: offer.PolicyIdentity, PreStateDigest: encodeDigest(testDigest("tap-lock-order-pre-state")), RequestedAt: 2}

	// Pause Start once its device session row is locked.
	barrier := newPolicyLockOrderBarrier(func(query string) bool {
		return strings.HasPrefix(query, "SELECT status,idle_expires_at,absolute_expires_at FROM device_sessions WHERE id=$1 AND device_id=$2 AND key_id=$3 FOR UPDATE")
	})
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	pool := policyLockOrderPool(ctx, t, harness, barrier)
	racingStore := NewStore(pool, auditRecorder, 16)
	fetcher := policy.NewService(pool, keys, audit.NewPostgresAppender())
	outcome := racePolicyLockOrder(ctx, t, harness, barrier,
		func(ctx context.Context) error { _, err := racingStore.Start(ctx, binding, start); return err },
		func(ctx context.Context) error {
			_, err := fetcher.Effective(ctx, endpoint.SessionTokenDigest(testDigest("tap-device-session")))
			return err
		})
	if deadlocks := barrier.deadlocks.Load(); deadlocks != 0 {
		t.Fatalf("tap start and policy fetch deadlocked (40P01 x%d): start=%v fetch=%v", deadlocks, outcome.held, outcome.waiter)
	}
	if outcome.held != nil || outcome.waiter != nil {
		t.Fatalf("start=%v fetch=%v, want both to succeed", outcome.held, outcome.waiter)
	}
	var state string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM tap_operation_targets WHERE endpoint_id=$1`, endpointID).Scan(&state); err != nil || state != "running" {
		t.Fatalf("tap target state=%q error=%v, want running", state, err)
	}
}
