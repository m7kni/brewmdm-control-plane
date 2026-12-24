package endpoint_test

import (
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
)

func TestRetiredPreauthorizedRecoveryRetention(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"retired", "outstanding-repair", "expired-repair", "revoked-repair", "completed-repair"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			fixture, owner, prepare, authorizations := newPreparedLifecycleEnvironment(t, 2)
			pool := fixture.harness.ApplicationPool()
			coordinate := lifecycleCoordinate(t, authorizations[0])
			completion := endpoint.NewClaimCompletionService(pool, audit.NewPostgresAppender(), testEnrollmentPolicyRecorder())
			receipt, input := enrolLifecycleEndpoint(t, fixture, prepare, coordinate, 0x65)
			deviceID, claimID := receipt.DeviceID, receipt.ClaimID
			retire := device.NewOwnerRetirementService(pool, audit.NewPostgresAppender(), command.NewStore(pool), 1)
			if _, err := retire.Retire(ctx, device.OwnerRetirementRequest{
				OwnerUserID: fixture.session.UserID, SessionID: fixture.session.ID, DeviceIDs: []string{deviceID},
				IdempotencyDigest: fixedDigest(0x66), RequestFingerprint: fixedDigest(0x67),
			}); err != nil {
				t.Fatalf("retire synthetic endpoint: %v", err)
			}

			oldID, successorID := authorizations[0].ID, authorizations[1].ID
			hasRepair := scenario != "retired"
			if hasRepair {
				recordSignedRepair(t, fixture, coordinate, successorID, deviceID)
			}
			var successor endpoint.EnrollmentReceipt
			if scenario == "completed-repair" {
				linked := lifecycleCoordinateWithKey(t, authorizations[1], coordinate.deviceKey)
				successor, _ = enrolLifecycleEndpoint(t, fixture, prepare, linked, 0x74)
				if successor.DeviceID == deviceID || successor.KeyID == receipt.KeyID || successor.DeviceName != receipt.DeviceName {
					t.Fatal("synthetic successor must be a distinct enrolment of the same name and key material")
				}
			} else if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints
				(id,name,platform,homebrew_prefix,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,last_seen_at,first_authoritative_activity_at)
				SELECT $1,name,platform,homebrew_prefix,endpoint_update_variant,'active',$2,statement_timestamp(),statement_timestamp(),statement_timestamp()
				FROM managed_endpoints WHERE id=$3`, uuid.New(), fixture.session.UserID, deviceID); err != nil {
				t.Fatalf("seed unrelated endpoint with the same name: %v", err)
			}

			exportState := persistDeviceAuditExport(t, fixture, deviceID)
			exportedBefore := exportState()
			observeLinks := func(wantUse, wantRepair bool) {
				t.Helper()
				use, repair, closed := recoveryDependencies(t, fixture, oldID, deviceID)
				if use != wantUse || repair != wantRepair || closed == wantUse {
					t.Fatalf("recovery dependency: use=%t repair=%t closed=%t; want use=%t repair=%t closed=%t", use, repair, closed, wantUse, wantRepair, !wantUse)
				}
			}
			sweep := func(id string) retention.Result { t.Helper(); return sweepTransientRetention(t, fixture, id) }
			sweep(uuid.NewString())
			observeLinks(true, hasRepair)
			agePreauthorizedClaim(t, fixture, claimID)
			preserved := func() string { t.Helper(); return preservedRecoveryHistory(t, fixture, oldID) }

			if hasRepair {
				switch scenario {
				case "expired-repair":
					if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE preauthorized_enrollment_authorizations
						SET created_at=statement_timestamp()-interval '3 hours', expires_at=statement_timestamp()-interval '2 hours' WHERE id=$1`, successorID); err != nil {
						t.Fatal(err)
					}
				case "revoked-repair":
					if _, err := owner.Revoke(ctx, fixture.session, successorID); err != nil {
						t.Fatalf("revoke the outstanding successor through Owner authority: %v", err)
					}
				case "completed-repair":
					acknowledgeLifecycleEndpoint(t, fixture, successor, 0x75)
				}
			}

			before := preserved()
			// The claim tombstone and closure are independently batched. An
			// earlier cursor position may put them in successive runs.
			sweep(uuid.NewString())
			runID := uuid.NewString()
			result := sweep(runID)
			observeLinks(false, false)
			if got := sweep(runID); !reflect.DeepEqual(got, result) {
				t.Fatal("retention retry did not return its original receipt")
			}
			if got := sweep(uuid.NewString()); got.AffectedCount() != 0 {
				t.Fatal("a new sweep repeated a settled recovery transition")
			}
			if preserved() != before || exportState() != exportedBefore {
				t.Fatal("closure changed endpoint, authority, receipt or audit history")
			}
			if hasRepair {
				var historicalID string
				if err := pool.QueryRow(ctx, repairedDevice, oldID, successorID).Scan(&historicalID); err != nil || historicalID != deviceID {
					t.Fatalf("repair no longer retains the exact predecessor: %v", err)
				}
			}
			if _, err := completion.Complete(ctx, input, unexpectedVerifier{t: t}); !errors.Is(err, endpoint.ErrClaimUnavailable) {
				t.Errorf("closed completion replay = %v, want unavailable", err)
			}
			if preserved() != before || exportState() != exportedBefore {
				t.Fatal("a refused replay changed history")
			}
		})
	}
}

// An Owner repair revoked the predecessor without retiring it. The repair
// route is gone, so the first maintenance closure after the predecessor's claim
// has passed retention ends its recovery, whether or not the repair settled.
// The predecessor stays revoked and unretired; maintenance releases only its
// live references, so no administrator database edit is needed.
func TestRepairRevokedPreauthorizedRecoveryEndsAfterClaimRetention(t *testing.T) {
	t.Parallel()
	for _, settlement := range []string{"unsettled", "successor-acknowledged", "successor-revoked"} {
		t.Run(settlement, func(t *testing.T) {
			ctx := t.Context()
			fixture, owner, prepare, authorizations := newPreparedLifecycleEnvironment(t, 2)
			pool := fixture.harness.ApplicationPool()
			coordinate := lifecycleCoordinate(t, authorizations[0])
			receipt, input := enrolLifecycleEndpoint(t, fixture, prepare, coordinate, 0x85)
			deviceID := receipt.DeviceID
			oldID, successorID := authorizations[0].ID, authorizations[1].ID
			revokeLifecycleEndpoint(t, fixture, deviceID, 0x86)
			recordSignedRepair(t, fixture, coordinate, successorID, deviceID)
			expirePreauthorizedClaimInsideRetention(t, fixture, receipt.ClaimID)
			exportState := persistDeviceAuditExport(t, fixture, deviceID)
			exportedBefore := exportState()
			sweeps := func() {
				t.Helper()
				sweepTransientRetention(t, fixture, uuid.NewString())
				sweepTransientRetention(t, fixture, uuid.NewString())
			}
			switch settlement {
			case "successor-acknowledged":
				successor, _ := enrolLifecycleEndpoint(t, fixture, prepare, lifecycleCoordinateWithKey(t, authorizations[1], coordinate.deviceKey), 0x8d)
				if successor.DeviceID == deviceID || successor.KeyID == receipt.KeyID {
					t.Fatal("synthetic successor must be a distinct enrolment of the same key material")
				}
				acknowledgeLifecycleEndpoint(t, fixture, successor, 0x8e)
			case "successor-revoked":
				if _, err := owner.Revoke(ctx, fixture.session, successorID); err != nil {
					t.Fatalf("revoke the unused successor through Owner authority: %v", err)
				}
			}
			sweeps()
			if use, repair, closed := recoveryDependencies(t, fixture, oldID, deviceID); !use || !repair || closed {
				t.Fatalf("claim inside retention: use=%t repair=%t closed=%t, want open recovery", use, repair, closed)
			}

			agePreauthorizedClaim(t, fixture, receipt.ClaimID)
			before := preservedRecoveryHistory(t, fixture, oldID)
			sweeps()
			if use, repair, closed := recoveryDependencies(t, fixture, oldID, deviceID); use || repair || !closed {
				t.Fatalf("repair kept its recovery dependency: use=%t repair=%t closed=%t", use, repair, closed)
			}
			if got := sweepTransientRetention(t, fixture, uuid.NewString()); got.AffectedCount() != 0 {
				t.Fatal("a new sweep repeated a settled recovery transition")
			}
			var status string
			var retired bool
			var historicalID string
			if err := pool.QueryRow(ctx, `SELECT e.status,e.retired_at IS NOT NULL,u.device_id::text
				FROM managed_endpoints e JOIN preauthorized_enrollment_authorization_uses u ON u.device_id=e.id
				JOIN preauthorized_enrollment_authorizations a ON a.repair_of=u.authorization_id
				WHERE e.id=$1 AND u.authorization_id=$2 AND a.id=$3`, deviceID, oldID, successorID).Scan(&status, &retired, &historicalID); err != nil || status != "revoked" || retired || historicalID != deviceID {
				t.Fatalf("closure must keep the revoked predecessor and its historical repair: status=%s retired=%t err=%v", status, retired, err)
			}
			completion := endpoint.NewClaimCompletionService(pool, audit.NewPostgresAppender(), testEnrollmentPolicyRecorder())
			if result, err := completion.Complete(ctx, input, unexpectedVerifier{t: t}); !errors.Is(err, endpoint.ErrClaimUnavailable) || !reflect.DeepEqual(result, endpoint.ClaimCompletionResult{}) {
				t.Errorf("closed completion replay = %v, want unavailable", err)
			}
			if preservedRecoveryHistory(t, fixture, oldID) != before || exportState() != exportedBefore {
				t.Fatal("closure or a refused replay changed endpoint, authority, receipt or audit history")
			}
		})
	}
}

// legacyMac presents the coordinate to recordSignedPrepare.
func (coordinate preparedLifecycleCoordinate) legacyMac() *reusableDevice {
	return &reusableDevice{input: endpoint.PreauthorizedClaimInitiationInput{
		ProposedName: "postgres-lock-regression", PublicKey: base64.RawURLEncoding.EncodeToString(coordinate.publicKey),
	}}
}

// recordSignedRepair rewrites a spent one-device token as the retired signed
// flow left it and links the Owner repair to its successor. An empty deviceID
// models a repair of a token whose Mac never finished enrolling.
func recordSignedRepair(t *testing.T, fixture *preauthorizedEnrollmentFixture, old preparedLifecycleCoordinate, successorID, deviceID string) {
	t.Helper()
	fingerprint := recordSignedPrepare(t, fixture, old.authorization.ID, old.legacyMac())
	pinRepairSuccessor(t, fixture, old.authorization.ID, successorID, fingerprint)
	var matches bool
	if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT endpoint_id IS NOT DISTINCT FROM NULLIF($2::text,'')::uuid
		FROM preauthorized_enrollment_authorization_uses WHERE authorization_id=$1`, old.authorization.ID, deviceID).Scan(&matches); err != nil || !matches {
		t.Fatalf("repair predecessor does not match: %v", err)
	}
}

func revokeLifecycleEndpoint(t *testing.T, fixture *preauthorizedEnrollmentFixture, deviceID string, marker byte) {
	t.Helper()
	pool := fixture.harness.ApplicationPool()
	if _, err := device.NewOwnerRevocationService(pool, audit.NewPostgresAppender(), command.NewStore(pool)).Revoke(t.Context(), device.OwnerRevocationRequest{
		OwnerUserID: fixture.session.UserID, SessionID: fixture.session.ID, DeviceID: deviceID,
		IdempotencyDigest: fixedDigest(marker), RequestFingerprint: fixedDigest(marker + 1),
	}); err != nil {
		t.Fatalf("revoke synthetic endpoint without retirement: %v", err)
	}
}

func TestTransientRetentionPreservesAbandonedPreauthorizedClaimReference(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	fixture, _, prepare, authorizations := newPreparedLifecycleEnvironment(t, 1)
	coordinate := lifecycleCoordinate(t, authorizations[0])
	claim := initiateLifecycleClaim(t, prepare, coordinate)
	claimID := claim.Message["claimId"].(string)
	agePreauthorizedClaim(t, fixture, claimID)

	pool := fixture.harness.ApplicationPool()
	service := retention.NewService(pool, audit.NewRetentionMaintenanceAppender())
	if _, err := service.Run(ctx, retention.RunInput{
		RunID: uuid.NewString(), Class: retention.TransientAuthDeviceState, Policy: recoveryRetentionPolicy{},
	}); err != nil {
		t.Fatalf("a retained unapproved claim must not fail the sweep: %v", err)
	}
	var status, usedClaimID, name string
	if err := pool.QueryRow(ctx, `SELECT c.status,c.id::text,c.proposed_name FROM device_enrollment_claims c
		JOIN preauthorized_enrollment_authorization_uses u ON u.claim_id=c.id WHERE u.authorization_id=$1`, authorizations[0].ID).Scan(&status, &usedClaimID, &name); err != nil {
		t.Fatal(err)
	}
	if status != "expired" || usedClaimID != claimID || name != "[retention-redacted]" {
		t.Fatal("expired claim did not retain its exact reference and lose its live content")
	}
}

// expirePreauthorizedClaimInsideRetention ends the claim's own life but keeps
// it inside the one-hour test retention window.
func expirePreauthorizedClaimInsideRetention(t *testing.T, fixture *preauthorizedEnrollmentFixture, id string) {
	t.Helper()
	if _, err := fixture.harness.MigrationPool().Exec(t.Context(), `UPDATE device_enrollment_claims
		SET created_at=statement_timestamp()-interval '61 minutes', expires_at=statement_timestamp()-interval '1 minute' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
}

func agePreauthorizedClaim(t *testing.T, fixture *preauthorizedEnrollmentFixture, id string) {
	t.Helper()
	if _, err := fixture.harness.MigrationPool().Exec(t.Context(), `UPDATE device_enrollment_claims
		SET created_at=statement_timestamp()-interval '3 hours', expires_at=statement_timestamp()-interval '2 hours' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
}

type recoveryRetentionPolicy struct{}

func (recoveryRetentionPolicy) Window(retention.Class) (time.Duration, bool) { return time.Hour, true }
func (recoveryRetentionPolicy) BatchSize(retention.Class) (int, bool)        { return 100, true }

func enrolLifecycleEndpoint(t *testing.T, fixture *preauthorizedEnrollmentFixture, prepare *endpoint.PreauthorizedEnrollmentPrepareService, coordinate preparedLifecycleCoordinate, marker byte) (endpoint.EnrollmentReceipt, endpoint.ClaimCompletionRequest) {
	t.Helper()
	ctx := t.Context()
	pool := fixture.harness.ApplicationPool()
	policy := testEnrollmentPolicyRecorder()
	claim := initiateLifecycleClaim(t, prepare, coordinate)
	claimID := claim.Message["claimId"].(string)
	secret := consumeLifecycleClaimProof(t, fixture, claim)
	challenge, err := endpoint.NewClaimConsumptionChallengeService(pool, policy, nil).Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{
		ClaimID: claimID, SecretDigest: secret, UnsignedBody: platformPrefixProposalBody(),
	})
	if err != nil {
		t.Fatal(err)
	}
	input := completionRequest(claimID, secret, fixedDigest(marker))
	completed, err := endpoint.NewClaimCompletionService(pool, audit.NewPostgresAppender(), policy).Complete(ctx, input, floorBoundEnrollmentCommitmentVerifier{
		authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch,
	})
	if err != nil || completed.CredentialState != endpoint.CredentialIssued {
		t.Fatalf("complete synthetic enrolment: state=%s err=%v", completed.CredentialState, err)
	}
	return completed.Receipt, input
}

// acknowledgeLifecycleEndpoint completes the first authenticated session for
// the exact enrolled endpoint and key.
func acknowledgeLifecycleEndpoint(t *testing.T, fixture *preauthorizedEnrollmentFixture, receipt endpoint.EnrollmentReceipt, marker byte) {
	t.Helper()
	ctx := t.Context()
	pool := fixture.harness.ApplicationPool()
	challenge, err := device.NewAuthenticationChallengeService(pool, nil).Issue(ctx, device.AuthenticationChallengeRequest{
		UnsignedBody: []byte(`{"deviceId":"` + receipt.DeviceID + `","keyId":"` + receipt.KeyID + `"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	ack, err := device.NewAuthenticationSessionService(pool, audit.NewPostgresAppender(), nil).Complete(ctx, device.AuthenticationSessionRequest{
		DeviceID: receipt.DeviceID, KeyID: receipt.KeyID, ChallengeID: challenge.ChallengeID,
		IdempotencyDigest: fixedDigest(marker), UnsignedBody: []byte(`{"messageType":"proof-submission"}`),
	}, acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)})
	if err != nil || ack.CredentialState != endpoint.CredentialIssued || ack.Receipt.DeviceID != receipt.DeviceID || ack.Receipt.KeyID != receipt.KeyID {
		t.Fatalf("acknowledge the exact synthetic endpoint: %v", err)
	}
}

func sweepTransientRetention(t *testing.T, fixture *preauthorizedEnrollmentFixture, runID string) retention.Result {
	t.Helper()
	result, err := retention.NewService(fixture.harness.ApplicationPool(), audit.NewRetentionMaintenanceAppender()).Run(t.Context(), retention.RunInput{
		RunID: runID, Class: retention.TransientAuthDeviceState, Policy: recoveryRetentionPolicy{},
	})
	if err != nil {
		t.Fatalf("transient retention: %v", err)
	}
	return result
}

// recoveryDependencies reports a live use, whether it has a repair successor,
// and whether the exact use has closed.
func recoveryDependencies(t *testing.T, fixture *preauthorizedEnrollmentFixture, authorizationID, deviceID string) (use, repair, closed bool) {
	t.Helper()
	if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT
		EXISTS (SELECT 1 FROM preauthorized_enrollment_authorization_uses WHERE authorization_id=$1 AND endpoint_id=$2),
		EXISTS (SELECT 1 FROM preauthorized_enrollment_authorizations a JOIN preauthorized_enrollment_authorization_uses u
			ON u.authorization_id=a.repair_of WHERE a.repair_of=$1 AND u.endpoint_id=$2),
		EXISTS (SELECT 1 FROM preauthorized_enrollment_authorization_uses WHERE authorization_id=$1 AND device_id=$2
			AND endpoint_id IS NULL AND recovery_closed_at IS NOT NULL)`,
		authorizationID, deviceID).Scan(&use, &repair, &closed); err != nil {
		t.Fatal(err)
	}
	return use, repair, closed
}

// preservedRecoveryHistory snapshots everything closure must leave alone:
// every endpoint, authority, receipt and audit row, including the repair pin,
// apart from the live use reference and its closure time.
func preservedRecoveryHistory(t *testing.T, fixture *preauthorizedEnrollmentFixture, authorizationID string) string {
	t.Helper()
	var snapshot string
	if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT jsonb_build_array(
		(SELECT jsonb_agg(to_jsonb(e) ORDER BY e.id) FROM managed_endpoints e),
		(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.id) FROM preauthorized_enrollment_authorizations a),
		(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.id) FROM preauthorized_enrollment_prepare_audit_events a),
		(SELECT jsonb_agg(to_jsonb(e) ORDER BY e.id) FROM audit_events e WHERE e.event_type<>'retention.maintenance.completed'),
		(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM endpoint_retirement_receipts r),
		(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.receipt_id,r.ordinal) FROM endpoint_retirement_receipt_members r),
		(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.idempotency_digest) FROM device_authority_receipts r),
		(SELECT jsonb_agg(CASE WHEN u.authorization_id=$1 THEN to_jsonb(u) - 'endpoint_id' - 'recovery_closed_at' ELSE to_jsonb(u) END ORDER BY u.id)
			FROM preauthorized_enrollment_authorization_uses u))::text`, authorizationID).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

// persistDeviceAuditExport stores a real exact-device audit export and
// returns a reader for its bytes, scope and bulk-read evidence.
func persistDeviceAuditExport(t *testing.T, fixture *preauthorizedEnrollmentFixture, deviceID string) func() string {
	t.Helper()
	ctx := t.Context()
	pool := fixture.harness.ApplicationPool()
	exporter, err := auditexport.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	eventTypes := []string{string(audit.DeviceEnrollmentCompleted)}
	page, err := exporter.Timeline(ctx, auditexport.TimelineQuery{DeviceID: deviceID, EventNames: eventTypes})
	if err != nil || len(page.Items) != 1 || page.WindowToken == "" {
		t.Fatalf("read synthetic exact-device audit window: rows=%d err=%v", len(page.Items), err)
	}
	artifact, err := exporter.Export(ctx, fixture.session.UserID, auditexport.Scope{
		DeviceID: deviceID, EventTypes: eventTypes, WindowToken: page.WindowToken,
	}, auditexport.JSON)
	if err != nil || artifact.RowCount != 1 || len(artifact.Content) == 0 {
		t.Fatalf("persist synthetic exact-device audit export: rows=%d err=%v", artifact.RowCount, err)
	}
	return func() string {
		t.Helper()
		var snapshot string
		if err := pool.QueryRow(ctx, `SELECT jsonb_build_array(to_jsonb(a),to_jsonb(b))::text
			FROM audit_export_artifacts a JOIN audit_export_bulk_reads b ON b.artifact_id=a.id
			WHERE a.id=$1 AND a.content=$2 AND encode(a.evidence_digest,'hex')=$3`, artifact.ID, artifact.Content, artifact.EvidenceDigest).Scan(&snapshot); err != nil {
			t.Fatalf("read original export bytes, scope and bulk-read evidence: %v", err)
		}
		return snapshot
	}
}
