package endpoint_test

import (
	"context"
	"crypto/rand"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Confirmed erasure refuses without changing anything while pre-authorised
// recovery still names the endpoint, and succeeds for the same endpoint once
// maintenance has removed the exact recovery references (#2514 AC3, #255).
// An unrelated endpoint with the same name and a retained audit export of the
// erased device are unchanged.
func TestErasureWaitsForPreauthorizedRecoveryToEnd(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"retired", "repair-revoked", "revoked-after-session", "revoked-before-session", "reusable-retired", "reusable-revoked"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			fixture, _, prepare, authorizations := newPreparedLifecycleEnvironment(t, 2)
			pool := fixture.harness.ApplicationPool()
			oldID, successorID := authorizations[0].ID, authorizations[1].ID
			var coordinate preparedLifecycleCoordinate
			var receipt endpoint.EnrollmentReceipt
			var completionInput endpoint.ClaimCompletionRequest
			reusable := scenario == "reusable-retired" || scenario == "reusable-revoked"
			if reusable {
				token := mintReusable(ctx, t, fixture, 1, 2, 48*time.Hour)[0]
				oldID = token.ID
				receipt = enrolReusableErasureEndpoint(t, fixture, prepare, token)
			} else {
				coordinate = lifecycleCoordinate(t, authorizations[0])
				receipt, completionInput = enrolLifecycleEndpoint(t, fixture, prepare, coordinate, 0xa5)
			}
			deviceID, name := receipt.DeviceID, receipt.DeviceName
			switch scenario {
			case "retired", "reusable-retired":
				retire := device.NewOwnerRetirementService(pool, audit.NewPostgresAppender(), command.NewStore(pool), 1)
				if _, err := retire.Retire(ctx, device.OwnerRetirementRequest{
					OwnerUserID: fixture.session.UserID, SessionID: fixture.session.ID, DeviceIDs: []string{deviceID},
					IdempotencyDigest: fixedDigest(0xa6), RequestFingerprint: fixedDigest(0xa7),
				}); err != nil {
					t.Fatalf("retire synthetic endpoint: %v", err)
				}
			case "repair-revoked":
				// The retired Owner repair revoked the predecessor without retiring it.
				revokeLifecycleEndpoint(t, fixture, deviceID, 0xa9)
				recordSignedRepair(t, fixture, coordinate, successorID, deviceID)
			case "revoked-after-session", "revoked-before-session", "reusable-revoked":
				if scenario == "revoked-after-session" {
					acknowledgeLifecycleEndpoint(t, fixture, receipt, 0xa8)
				}
				revokeLifecycleEndpoint(t, fixture, deviceID, 0xa9)
			}
			unrelatedID := uuid.NewString()
			if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints
				(id,name,platform,homebrew_prefix,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,last_seen_at,first_authoritative_activity_at)
				SELECT $1,name,platform,homebrew_prefix,endpoint_update_variant,'active',$2,statement_timestamp(),statement_timestamp(),statement_timestamp()
				FROM managed_endpoints WHERE id=$3`, unrelatedID, fixture.session.UserID, deviceID); err != nil {
				t.Fatalf("seed unrelated endpoint with the same name: %v", err)
			}
			unrelatedRow := func() string { t.Helper(); return endpointRow(t, fixture, unrelatedID) }
			unrelatedBefore := unrelatedRow()
			exportState := persistDeviceAuditExport(t, fixture, deviceID)
			exportedBefore := exportState()
			priorAudit := deviceAuditCount(t, fixture, deviceID)
			if priorAudit == 0 {
				t.Fatal("the synthetic endpoint has no audit history to keep")
			}

			eraser := newErasureActor(t, fixture)
			service := device.NewErasureService(pool, audit.NewPostgresAppender())
			erase := func(ctx context.Context, actor erasureActor, target, confirm string) (device.ErasureReceipt, error) {
				t.Helper()
				return service.Erase(ctx, device.ErasureRequest{
					UserID: actor.userID, SessionID: actor.sessionID, DeviceID: target, ConfirmDeviceName: confirm,
				})
			}
			snapshot := func() string {
				t.Helper()
				return preservedRecoveryHistory(t, fixture, oldID) + exportState() + deviceAuthorityRows(t, fixture, deviceID)
			}

			before := snapshot()
			if _, err := erase(eraser.ctx, eraser, deviceID, name); !errors.Is(err, device.ErrDeviceErasureRecoveryOpen) {
				t.Fatalf("erasure while recovery is open = %v, want the recovery refusal", err)
			}
			if _, err := erase(eraser.ctx, eraser, deviceID, name+" "); !errors.Is(err, device.ErrDeviceErasureConflict) {
				t.Errorf("erasure with an inexact name = %v, want conflict", err)
			}
			if _, err := erase(eraser.ctx, eraser, unrelatedID, name); !errors.Is(err, device.ErrDeviceErasureConflict) {
				t.Errorf("erasure of an active endpoint = %v, want conflict", err)
			}
			stale := newErasureActor(t, fixture)
			if _, err := pool.Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() - interval '1 hour' WHERE id = $1`, stale.sessionID); err != nil {
				t.Fatal(err)
			}
			if _, err := erase(stale.ctx, stale, deviceID, name); !errors.Is(err, device.ErrDeviceErasureForbidden) {
				t.Errorf("erasure without fresh SSO authority = %v, want forbidden", err)
			}
			if snapshot() != before || unrelatedRow() != unrelatedBefore || erasedEvents(t, fixture) != 0 {
				t.Fatal("a refused erasure changed endpoint, recovery, receipt or audit state")
			}

			agePreauthorizedClaim(t, fixture, receipt.ClaimID)
			if scenario == "revoked-before-session" {
				// Until maintenance closes it, a lost response still replays its
				// receipt and issues no new authority.
				completion := endpoint.NewClaimCompletionService(pool, audit.NewPostgresAppender(), testEnrollmentPolicyRecorder())
				replayed, err := completion.Complete(ctx, completionInput, unexpectedVerifier{t: t})
				if err != nil || replayed.CredentialState != endpoint.CredentialNotReissued || replayed.SessionToken != "" || !reflect.DeepEqual(replayed.Receipt, receipt) {
					t.Fatalf("ordinary revocation lost the exact receipt or issued new authority: %v", err)
				}
			}
			sweepTransientRetention(t, fixture, uuid.NewString())
			sweepTransientRetention(t, fixture, uuid.NewString())
			if use, repair, closed := recoveryDependencies(t, fixture, oldID, deviceID); use || repair || !closed {
				t.Fatalf("maintenance did not release recovery references: use=%t repair=%t closed=%t", use, repair, closed)
			}
			var claimStatus, claimName string
			if err := pool.QueryRow(ctx, `SELECT status,proposed_name FROM device_enrollment_claims WHERE id=$1`, receipt.ClaimID).Scan(&claimStatus, &claimName); err != nil {
				t.Fatal(err)
			}
			if claimStatus != "expired" || claimName != "[retention-redacted]" {
				t.Fatal("maintenance did not redact the retained claim")
			}

			erased, err := erase(eraser.ctx, eraser, deviceID, name)
			if err != nil || erased.DeviceID != deviceID || erased.ErasedByUserID != eraser.userID || erased.ErasedAt.IsZero() {
				t.Fatalf("erasure after recovery ended = %#v, %v", erased, err)
			}
			var endpoints, keys, sessions, closedUses int
			if err := pool.QueryRow(ctx, `SELECT
				(SELECT count(*) FROM managed_endpoints WHERE id=$1),
				(SELECT count(*) FROM device_keys WHERE device_id=$1),
				(SELECT count(*) FROM device_sessions WHERE device_id=$1),
				(SELECT count(*) FROM preauthorized_enrollment_authorization_uses
					WHERE authorization_id=$2 AND device_id=$1 AND endpoint_id IS NULL AND recovery_closed_at IS NOT NULL)`,
				deviceID, oldID).Scan(&endpoints, &keys, &sessions, &closedUses); err != nil {
				t.Fatal(err)
			}
			if endpoints != 0 || keys != 0 || sessions != 0 {
				t.Fatalf("erased device left endpoint=%d keys=%d sessions=%d", endpoints, keys, sessions)
			}
			if closedUses != 1 {
				t.Fatal("erasure removed the spent authorisation's historical use")
			}
			var actor, subject, data string
			if err := pool.QueryRow(ctx, `SELECT actor_user_id::text, subject_id::text, data::text
				FROM audit_events WHERE event_type='device.erased'`).Scan(&actor, &subject, &data); err != nil {
				t.Fatalf("read the single erasure audit event: %v", err)
			}
			if actor != eraser.userID || subject != deviceID || data != `{"serialNumber": null, "schemaVersion": 1}` {
				t.Fatalf("erasure audit = actor %s subject %s data %s", actor, subject, data)
			}
			if got := deviceAuditCount(t, fixture, deviceID); got != priorAudit+1 {
				t.Fatalf("audit events naming the device = %d, want the %d earlier ones and the erasure", got, priorAudit)
			}
			if exportState() != exportedBefore || unrelatedRow() != unrelatedBefore {
				t.Fatal("erasure changed the retained audit export or the unrelated endpoint")
			}
			if reusable {
				var state string
				var uses int
				if err := pool.QueryRow(ctx, `SELECT state,use_count FROM preauthorized_enrollment_authorizations WHERE id=$1`, oldID).Scan(&state, &uses); err != nil || state != "active" || uses != 1 {
					t.Fatalf("erasure changed the reusable token or refunded the use: state=%s uses=%d err=%v", state, uses, err)
				}
			}
			if _, err := erase(eraser.ctx, eraser, deviceID, name); !errors.Is(err, device.ErrDeviceErasureNotFound) {
				t.Errorf("repeated erasure = %v, want not found", err)
			}
			if erasedEvents(t, fixture) != 1 {
				t.Fatal("a repeated erasure appended another audit event")
			}
		})
	}
}

func enrolReusableErasureEndpoint(t *testing.T, fixture *preauthorizedEnrollmentFixture, prepare *endpoint.PreauthorizedEnrollmentPrepareService, token endpoint.PreauthorizedEnrollmentAuthorization) endpoint.EnrollmentReceipt {
	t.Helper()
	ctx := t.Context()
	pool := fixture.harness.ApplicationPool()
	agent := newReusableDevice(t, "reusable-erasure-fixture", token.Capability)
	created, err := prepare.InitiatePreauthorized(ctx, agent.input)
	if err != nil || !created.Created {
		t.Fatalf("reserve reusable enrolment: %v", err)
	}
	agent.created = created
	if agent.prove(ctx, t, fixture) {
		t.Fatal("reusable enrolment proof refused")
	}
	policy := testEnrollmentPolicyRecorder()
	challenge, err := endpoint.NewClaimConsumptionChallengeService(pool, policy, nil).Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{
		ClaimID: agent.claimID(), SecretDigest: agent.secretDigest(t), UnsignedBody: platformPrefixProposalBody(),
	})
	if err != nil {
		t.Fatalf("issue reusable enrolment challenge: %v", err)
	}
	completed, err := endpoint.NewClaimCompletionService(pool, audit.NewPostgresAppender(), policy).Complete(ctx,
		completionRequest(agent.claimID(), agent.secretDigest(t), fixedDigest(0xab)), floorBoundEnrollmentCommitmentVerifier{
			authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch,
		})
	if err != nil || completed.CredentialState != endpoint.CredentialIssued {
		t.Fatalf("complete reusable enrolment: state=%s err=%v", completed.CredentialState, err)
	}
	return completed.Receipt
}

type erasureActor struct {
	ctx       context.Context
	userID    string
	sessionID string
}

// newErasureActor seeds a built-in Admin with a freshly minted SSO session and
// returns a context under SSO session authority, as the serving router has.
func newErasureActor(t *testing.T, fixture *preauthorizedEnrollmentFixture) erasureActor {
	t.Helper()
	ctx := t.Context()
	pool := fixture.harness.ApplicationPool()
	userID := uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'admin',false FROM person`, userID); err != nil {
		t.Fatalf("seed SSO Admin: %v", err)
	}
	identity := testdb.EnsureIdentity(ctx, t, pool, userID)
	var minted auth.OIDCGeneralSessionV1
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) (err error) {
		minted, err = auth.MintOIDCGeneralSessionV1(ctx, tx, userID, identity, rand.Reader)
		return err
	}); err != nil {
		t.Fatalf("mint fresh SSO session: %v", err)
	}
	return erasureActor{ctx: ctx, userID: userID.String(), sessionID: minted.Session.ID}
}

func endpointRow(t *testing.T, fixture *preauthorizedEnrollmentFixture, id string) string {
	t.Helper()
	var row string
	if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT to_jsonb(e)::text FROM managed_endpoints e WHERE id=$1`, id).Scan(&row); err != nil {
		t.Fatal(err)
	}
	return row
}

func deviceAuthorityRows(t *testing.T, fixture *preauthorizedEnrollmentFixture, id string) string {
	t.Helper()
	var rows string
	if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT jsonb_build_array(
		(SELECT jsonb_agg(to_jsonb(k) ORDER BY k.id) FROM device_keys k WHERE k.device_id=$1),
		(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.id) FROM device_sessions s WHERE s.device_id=$1))::text`, id).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

func deviceAuditCount(t *testing.T, fixture *preauthorizedEnrollmentFixture, id string) int {
	t.Helper()
	var count int
	if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events
		WHERE (subject_id=$1 OR actor_device_id=$1) AND event_type<>'retention.maintenance.completed'`, id).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func erasedEvents(t *testing.T, fixture *preauthorizedEnrollmentFixture) int {
	t.Helper()
	var count int
	if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE event_type='device.erased'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}
