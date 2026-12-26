package tap

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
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

// Regression for #126 (hazard 2): every tap ingress path must lock the endpoint
// before device_keys, device_sessions and tap_operation_targets, matching
// deviceauthority.ResolveActiveSession and policy fetch so shared policy locks
// cannot turn tap ingress into a 40P01 deadlock.
func TestTapIngressLocksEndpointBeforeDeviceKeySessionAndTarget(t *testing.T) {
	setup := func(t *testing.T, tag string) (context.Context, *Store, *testdbHarnessRef, DeviceBinding, string, string, string) {
		t.Helper()
		ctx := context.Background()
		harness := startTapSchema(t)
		if _, err := harness.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin='https://control.example.test' WHERE singleton`); err != nil {
			t.Fatal(err)
		}
		ownerID, ownerSessionID := seedTapOwner(ctx, t, harness)
		endpointID, keyID, deviceSessionID := seedTapEndpoint(ctx, t, harness, ownerID)
		material := sha256.Sum256([]byte("tap ingress lock order wrapping material " + tag))
		keys, err := policy.NewStaticWrappingKeyProvider(1, material[:])
		if err != nil {
			t.Fatal(err)
		}
		open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
		input, err := policy.NewAuthoringInput(open, open)
		if err != nil {
			t.Fatal(err)
		}
		activation, err := policy.NewActivationRequest(ownerID, ownerSessionID, 0, endpoint.IdempotencyDigest(testDigest("tap-ingress-activation-"+tag)), endpoint.RequestFingerprint(testDigest("tap-ingress-activation-fp-"+tag)), input)
		if err != nil {
			t.Fatal(err)
		}
		policyService := policy.NewService(harness.ApplicationPool(), keys, audit.NewPostgresAppender())
		if receipt, err := policyService.Activate(ctx, activation); err != nil || receipt.Revision != 1 {
			t.Fatalf("activate policy = %#v, %v", receipt, err)
		}
		auditRecorder, err := NewPostgresAuditRecorder(audit.NewPostgresAppender())
		if err != nil {
			t.Fatal(err)
		}
		store := NewStore(harness.ApplicationPool(), auditRecorder, 16)
		created, err := store.Create(ctx, CreateInput{
			OwnerUserID: ownerID, SessionID: ownerSessionID,
			IdempotencyDigest: testDigest("tap-ingress-create-" + tag), RequestFingerprint: testDigest("tap-ingress-create-fp-" + tag),
			TapName: "owner/tools", GitRemoteURL: "https://git.example.com/owner/tools.git", TargetEndpointIDs: []string{endpointID},
		})
		if err != nil {
			t.Fatalf("Create() error = %v", err)
		}
		binding := DeviceBinding{EndpointID: endpointID, KeyID: keyID, SessionID: deviceSessionID}
		return ctx, store, &testdbHarnessRef{harness: harness, keys: keys, audit: auditRecorder}, binding, created.ID, endpointID, keyID
	}

	t.Run("start against active session resolution", func(t *testing.T) {
		ctx, store, ref, binding, operationID, endpointID, _ := setup(t, "start-session")
		offer, err := store.NextOffer(ctx, binding)
		if err != nil {
			t.Fatalf("NextOffer() error = %v", err)
		}
		ack := protocol.OperationAcknowledgementRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: encodeDigest(testDigest("tap-ingress-start-journal")), AcknowledgedAt: 1}
		if _, err := store.Acknowledge(ctx, binding, ack); err != nil {
			t.Fatalf("Acknowledge() error = %v", err)
		}
		start := protocol.OperationStartRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: ack.JournalDigest, PolicyIdentity: offer.PolicyIdentity, PreStateDigest: encodeDigest(testDigest("tap-ingress-start-pre-state")), RequestedAt: 2}

		barrier := newPolicyLockOrderBarrier(func(query string) bool {
			return strings.HasPrefix(query, "SELECT status,idle_expires_at,absolute_expires_at FROM device_sessions WHERE id=$1 AND device_id=$2 AND key_id=$3 FOR UPDATE")
		})
		raceCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		pool := policyLockOrderPool(raceCtx, t, ref.harness, barrier)
		racingStore := NewStore(pool, ref.audit, 16)
		outcome := racePolicyLockOrder(raceCtx, t, ref.harness, barrier,
			func(ctx context.Context) error { _, err := racingStore.Start(ctx, binding, start); return err },
			func(ctx context.Context) error {
				return storepkg.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
					_, err := deviceauthority.ResolveActiveSession(ctx, tx, endpoint.SessionTokenDigest(testDigest("tap-device-session")))
					return err
				})
			})
		if deadlocks := barrier.deadlocks.Load(); deadlocks != 0 {
			t.Fatalf("tap start and session resolution deadlocked (40P01 x%d): start=%v session=%v", deadlocks, outcome.held, outcome.waiter)
		}
		if outcome.held != nil || outcome.waiter != nil {
			t.Fatalf("start=%v session=%v, want both to succeed", outcome.held, outcome.waiter)
		}
		var state string
		if err := ref.harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM tap_operation_targets WHERE operation_id=$1 AND endpoint_id=$2`, operationID, endpointID).Scan(&state); err != nil || state != "running" {
			t.Fatalf("tap target state=%q error=%v, want running", state, err)
		}
	})

	for _, name := range []string{"next-offer", "acknowledge", "accept-failure", "accept-result"} {
		t.Run(name, func(t *testing.T) {
			ctx, store, ref, binding, operationID, endpointID, keyID := setup(t, name)
			var waiter func(context.Context, *Store) error
			switch name {
			case "next-offer":
				waiter = func(ctx context.Context, s *Store) error { _, err := s.NextOffer(ctx, binding); return err }
			case "acknowledge":
				offer, err := store.NextOffer(ctx, binding)
				if err != nil {
					t.Fatalf("NextOffer() error = %v", err)
				}
				ack := protocol.OperationAcknowledgementRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: encodeDigest(testDigest("tap-ingress-ack-journal")), AcknowledgedAt: 1}
				waiter = func(ctx context.Context, s *Store) error { _, err := s.Acknowledge(ctx, binding, ack); return err }
			case "accept-failure":
				offer, err := store.NextOffer(ctx, binding)
				if err != nil {
					t.Fatalf("NextOffer() error = %v", err)
				}
				var exactOffer []byte
				if err := ref.harness.ApplicationPool().QueryRow(ctx, `SELECT offer_json FROM tap_operation_delivery_attempts WHERE id=$1`, offer.DeliveryAttemptID).Scan(&exactOffer); err != nil {
					t.Fatal(err)
				}
				attemptID, err := uuid.Parse(offer.DeliveryAttemptID)
				if err != nil {
					t.Fatal(err)
				}
				failure := protocol.OperationFailureRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationFailureRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: encodeDigest(tapCustodyDigest(attemptID, exactOffer)), Stage: "prelaunch", FailureReason: "policy-changed", FailedAt: 1}
				waiter = func(ctx context.Context, s *Store) error {
					_, err := s.AcceptFailure(ctx, binding, failure)
					return err
				}
			case "accept-result":
				offer, err := store.NextOffer(ctx, binding)
				if err != nil {
					t.Fatalf("NextOffer() error = %v", err)
				}
				ack := protocol.OperationAcknowledgementRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: encodeDigest(testDigest("tap-ingress-result-journal")), AcknowledgedAt: 1}
				if _, err := store.Acknowledge(ctx, binding, ack); err != nil {
					t.Fatalf("Acknowledge() error = %v", err)
				}
				start := protocol.OperationStartRequestV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: ack.JournalDigest, PolicyIdentity: offer.PolicyIdentity, PreStateDigest: encodeDigest(testDigest("tap-ingress-result-pre-state")), RequestedAt: 2}
				if _, err := store.Start(ctx, binding, start); err != nil {
					t.Fatalf("Start() error = %v", err)
				}
				reportDigest := testDigest("tap-ingress-result-report")
				postDigest := encodeDigest(testDigest("tap-ingress-result-post-state"))
				planBytes, err := protocol.BuildHomebrewDependencyPlanBytesV3(protocol.HomebrewPolicyOperationV1TapAdd, protocol.HomebrewDependencyPlanTargetV1{Kind: protocol.HomebrewDependencyPlanTargetKindV1Tap, Identity: "owner/tools"}, nil)
				if err != nil {
					t.Fatal(err)
				}
				planDigest := sha256.Sum256(planBytes)
				if _, err := ref.harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_containment_reports(device_id,execution_id,request_digest,operation,target_kind,target_identity,effective_revision,authenticated_envelope_digest,plan_digest,pre_state_digest,post_state_digest,outcome,compliance_status,accepted_at)
					VALUES($1,$2,$3,'tap-add','tap','owner/tools',$4,$5,$6,$7,$8,'executed-contained','compliant',clock_timestamp())`, endpointID, operationID, reportDigest, int64(offer.PolicyIdentity.EffectiveRevision), offer.PolicyIdentity.AuthenticatedEnvelopeDigest, encodeDigest(planDigest[:]), start.PreStateDigest, postDigest); err != nil { // #nosec G115 -- fixture policy revision is 1.
					t.Fatalf("seed tap containment report: %v", err)
				}
				empty := sha256.Sum256(nil)
				result := protocol.OperationResultV1{
					OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
					OperationID:     operationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
					JournalDigest: ack.JournalDigest, PostStateDigest: &postDigest,
					ContainmentReportDigest: encodeDigest(reportDigest),
					OutputManifest: protocol.OperationOutputManifestV1{
						OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
						Disposition:     "not-captured", ChunkDigests: []string{}, AggregateDigest: encodeDigest(empty[:]),
					},
					CompletedAt: uint64(time.Now().Unix()), // #nosec G115 -- test wall clock is positive.
				}
				waiter = func(ctx context.Context, s *Store) error { _, err := s.AcceptResult(ctx, binding, result); return err }
			}

			// Pause policy fetch right after locking managed_endpoints, before
			// device_keys or device_sessions. A tap path that follows endpoint-first
			// order must block on managed_endpoints without holding the target or key.
			barrier := newPolicyLockOrderBarrier(func(query string) bool {
				return strings.Contains(query, "FROM managed_endpoints") && strings.Contains(query, "FOR UPDATE")
			})
			raceCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			pool := policyLockOrderPool(raceCtx, t, ref.harness, barrier)
			fetcher := policy.NewService(pool, ref.keys, audit.NewPostgresAppender())
			racingStore := NewStore(pool, ref.audit, 16)
			var targetLockedEarly, keyLockedEarly bool
			outcome := racePolicyLockOrderWhileWaiting(raceCtx, t, ref.harness, barrier,
				func(ctx context.Context) error {
					_, err := fetcher.Effective(ctx, endpoint.SessionTokenDigest(testDigest("tap-device-session")))
					return err
				},
				func(ctx context.Context) error { return waiter(ctx, racingStore) },
				func(ctx context.Context) {
					if _, err := ref.harness.AdminPool().Exec(ctx, `SELECT 1 FROM tap_operation_targets WHERE operation_id=$1 AND endpoint_id=$2 FOR UPDATE NOWAIT`, operationID, endpointID); err != nil {
						targetLockedEarly = true
					}
					if _, err := ref.harness.AdminPool().Exec(ctx, `SELECT 1 FROM device_keys WHERE device_id=$1 AND id=$2 FOR UPDATE NOWAIT`, endpointID, keyID); err != nil {
						keyLockedEarly = true
					}
				})
			if deadlocks := barrier.deadlocks.Load(); deadlocks != 0 {
				t.Fatalf("tap %s and policy fetch deadlocked (40P01 x%d): fetch=%v tap=%v", name, deadlocks, outcome.held, outcome.waiter)
			}
			if targetLockedEarly || keyLockedEarly {
				t.Fatalf("tap %s locked target (%t) or key (%t) before waiting on managed_endpoints", name, targetLockedEarly, keyLockedEarly)
			}
			if outcome.held != nil || outcome.waiter != nil {
				t.Fatalf("fetch=%v tap %s=%v, want both to succeed", outcome.held, name, outcome.waiter)
			}
		})
	}
}

type testdbHarnessRef struct {
	harness *testdb.Harness
	keys    policy.WrappingKeyProvider
	audit   AuditRecorder
}

// Regression for #126: tap.Store.NextOffer's legacy requires_software_manage IS
// NULL fallback must lock policy_state in shared mode before managed_endpoints
// and stay strictly shared so it neither blocks against concurrent shared
// readers nor inverts lock order against policy writers.
func TestTapNextOfferLegacyFallbackStaysShared(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	harness := startTapSchema(t)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin='https://control.example.test' WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	ownerID, ownerSessionID := seedTapOwner(ctx, t, harness)
	endpointID, keyID, deviceSessionID := seedTapEndpoint(ctx, t, harness, ownerID)
	material := sha256.Sum256([]byte("tap legacy fallback shared policy wrapping material"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	if err != nil {
		t.Fatal(err)
	}
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	input, err := policy.NewAuthoringInput(open, open)
	if err != nil {
		t.Fatal(err)
	}
	activation, err := policy.NewActivationRequest(ownerID, ownerSessionID, 0, endpoint.IdempotencyDigest(testDigest("tap-legacy-fallback-activation")), endpoint.RequestFingerprint(testDigest("tap-legacy-fallback-activation-fp")), input)
	if err != nil {
		t.Fatal(err)
	}
	if receipt, err := policy.NewService(harness.ApplicationPool(), keys, audit.NewPostgresAppender()).Activate(ctx, activation); err != nil || receipt.Revision != 1 {
		t.Fatalf("activate policy = %#v, %v", receipt, err)
	}
	auditRecorder, err := NewPostgresAuditRecorder(audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(harness.ApplicationPool(), auditRecorder, 16)
	created, err := store.Create(ctx, CreateInput{
		OwnerUserID: ownerID, SessionID: ownerSessionID,
		IdempotencyDigest: testDigest("tap-legacy-fallback-create"), RequestFingerprint: testDigest("tap-legacy-fallback-create-fp"),
		TapName: "owner/tools", GitRemoteURL: "https://git.example.com/owner/tools.git", TargetEndpointIDs: []string{endpointID},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE tap_operations SET requires_software_manage=NULL WHERE id=$1`, created.ID); err != nil {
		t.Fatal(err)
	}

	sharedTx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sharedTx.Rollback(context.Background()) })
	if _, err := policy.LockStateForShare(ctx, sharedTx); err != nil {
		t.Fatal(err)
	}

	pollCtx, pollCancel := context.WithTimeout(ctx, 5*time.Second)
	defer pollCancel()
	binding := DeviceBinding{EndpointID: endpointID, KeyID: keyID, SessionID: deviceSessionID}
	if _, err := store.NextOffer(pollCtx, binding); !errors.Is(err, ErrNotFound) || pollCtx.Err() != nil {
		t.Fatalf("tap NextOffer() on legacy row with concurrent shared policy reader = %v (ctx=%v), want %v within 5s", err, pollCtx.Err(), ErrNotFound)
	}
	var closedReason *string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT closed_reason FROM tap_operation_targets WHERE operation_id=$1 AND endpoint_id=$2`, created.ID, endpointID).Scan(&closedReason); err != nil || closedReason == nil || *closedReason != "requester-ended" {
		t.Fatalf("legacy tap target closed_reason = %v, err=%v; want requester-ended", closedReason, err)
	}
}
