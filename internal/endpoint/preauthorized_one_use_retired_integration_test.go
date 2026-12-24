package endpoint_test

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

// Model the durable records that survive the retirement of signed prepare.
// Migration 309 copied the key pin onto the successor. The spent use retains
// the predecessor device even after retention releases its live reference.
func recordSignedPrepare(t *testing.T, fixture *preauthorizedEnrollmentFixture, authorizationID string, mac *reusableDevice) []byte {
	t.Helper()
	publicKey, err := base64.RawURLEncoding.DecodeString(mac.input.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256(publicKey)
	pool := fixture.harness.MigrationPool()
	if tag, err := pool.Exec(t.Context(), `UPDATE preauthorized_enrollment_authorizations
		SET bound_device_key_fingerprint=$2,bound_at=reserved_at WHERE id=$1`, authorizationID, fingerprint[:]); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("record binding: %v, %v", tag, err)
	}
	if tag, err := pool.Exec(t.Context(), `UPDATE preauthorized_enrollment_authorization_uses
		SET key_fingerprint=NULL WHERE authorization_id=$1`, authorizationID); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("record spent use: %v, %v", tag, err)
	}
	return fingerprint[:]
}

func pinRepairSuccessor(t *testing.T, fixture *preauthorizedEnrollmentFixture, oldID, successorID string, fingerprint []byte) {
	t.Helper()
	if tag, err := fixture.harness.MigrationPool().Exec(t.Context(), `UPDATE preauthorized_enrollment_authorizations
		SET repair_of=$1,repair_key_fingerprint=$2 WHERE id=$3`, oldID, fingerprint, successorID); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("record repair successor: %v, %v", tag, err)
	}
}

const repairedDevice = `SELECT u.device_id::text FROM preauthorized_enrollment_authorization_uses u
	JOIN preauthorized_enrollment_authorizations a ON a.repair_of=u.authorization_id
	WHERE u.authorization_id=$1 AND a.id=$2 AND u.endpoint_id IS NULL AND u.recovery_closed_at IS NOT NULL`

// TestRetiredOneUseRecoveryDoesNotHoldARevokedDevice accounts for enrolments
// and repairs the retired signed flow left behind (#259). No route can answer
// them any more, so retention closes each one, and the device can be erased.
func TestRetiredOneUseRecoveryDoesNotHoldARevokedDevice(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"never-acknowledged", "outstanding-repair"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			fixture := newPreauthorizedEnrollmentFixture(t)
			pool := fixture.harness.ApplicationPool()
			tokens := mintReusable(ctx, t, fixture, 2, 1, time.Hour)
			service := newReusablePrepareService(t, fixture)
			mac := newReusableDevice(t, "legacy-one-use-mac", tokens[0].Capability)
			deviceID := enrolOnClaimRoute(ctx, t, fixture, service, &mac, 0x31)
			fingerprint := recordSignedPrepare(t, fixture, tokens[0].ID, &mac)

			revoke := device.NewOwnerRevocationService(pool, audit.NewPostgresAppender(), command.NewStore(pool))
			if _, err := revoke.Revoke(ctx, device.OwnerRevocationRequest{
				OwnerUserID: fixture.session.UserID, SessionID: fixture.session.ID, DeviceID: deviceID,
				IdempotencyDigest: fixedDigest(0x32), RequestFingerprint: fixedDigest(0x33),
			}); err != nil {
				t.Fatalf("revoke the enrolled Mac: %v", err)
			}
			if scenario == "outstanding-repair" {
				pinRepairSuccessor(t, fixture, tokens[0].ID, tokens[1].ID, fingerprint)
			}

			eraser := newErasureActor(t, fixture)
			erase := func() error {
				_, err := device.NewErasureService(pool, audit.NewPostgresAppender()).Erase(eraser.ctx, device.ErasureRequest{
					UserID: eraser.userID, SessionID: eraser.sessionID, DeviceID: deviceID, ConfirmDeviceName: mac.input.ProposedName,
				})
				return err
			}
			// Inside the claim's retention window nothing closes.
			sweepTransientRetention(t, fixture, uuid.NewString())
			if err := erase(); !errors.Is(err, device.ErrDeviceErasureRecoveryOpen) {
				t.Fatalf("erasure inside claim retention = %v, want the recovery refusal", err)
			}
			agePreauthorizedClaim(t, fixture, mac.claimID())
			sweepTransientRetention(t, fixture, uuid.NewString())
			sweepTransientRetention(t, fixture, uuid.NewString())
			if use, repair, closed := recoveryDependencies(t, fixture, tokens[0].ID, deviceID); use || repair || !closed {
				t.Fatalf("retired one-use recovery still holds the device: use=%t repair=%t closed=%t", use, repair, closed)
			}
			if err := erase(); err != nil {
				t.Fatalf("erase the device after its retired recovery closed: %v", err)
			}
			if scenario != "outstanding-repair" {
				return
			}
			var historical string
			if err := pool.QueryRow(ctx, repairedDevice, tokens[0].ID, tokens[1].ID).Scan(&historical); err != nil || historical != deviceID {
				t.Fatalf("closed repair names %q, want its predecessor: %v", historical, err)
			}
			// The unspent successor keeps its pin to the repaired Mac's key.
			other := newReusableDevice(t, "other-mac", tokens[1].Capability)
			if _, err := service.InitiatePreauthorized(ctx, other.input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
				t.Fatalf("another Mac on the repair successor = %v, want forbidden", err)
			}
			mac.input.PreAuthorization, mac.created = tokens[1].Capability, endpoint.PreauthorizedClaimInitiationResult{}
			if replacement := enrolOnClaimRoute(ctx, t, fixture, service, &mac, 0x34); replacement == deviceID {
				t.Fatal("the repaired Mac reused its revoked identity")
			}
		})
	}
}

// TestBoundOneUseTokenIsRefusedAtClaimAndCompletion: the retired signed prepare flow
// bound a token to one device key (#259). The claim route must not start such
// a token, and must not finish one that is already past its proof. Removing
// the binding lets the same Mac through each time, so the binding alone caused
// the refusal.
func TestBoundOneUseTokenIsRefusedAtClaimAndCompletion(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	fixture := newPreauthorizedEnrollmentFixture(t)
	pool := fixture.harness.ApplicationPool()
	tokens := mintReusable(ctx, t, fixture, 2, 1, time.Hour)
	service := newReusablePrepareService(t, fixture)
	setBinding := func(t *testing.T, authorizationID string, mac *reusableDevice) {
		t.Helper()
		var fingerprint []byte
		if mac != nil {
			publicKey, err := base64.RawURLEncoding.DecodeString(mac.input.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(publicKey)
			fingerprint = digest[:]
		}
		if tag, err := pool.Exec(ctx, `UPDATE preauthorized_enrollment_authorizations
			SET bound_device_key_fingerprint=$2,bound_at=CASE WHEN $2::bytea IS NULL THEN NULL ELSE created_at END WHERE id=$1`, authorizationID, fingerprint); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("set the token's binding: rows=%d err=%v", tag.RowsAffected(), err)
		}
	}
	count := func(t *testing.T, query string, arguments ...any) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, query, arguments...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	t.Run("claim", func(t *testing.T) {
		mac := newReusableDevice(t, "bound-before-claim", tokens[0].Capability)
		setBinding(t, tokens[0].ID, &mac)
		if _, err := service.InitiatePreauthorized(ctx, mac.input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
			t.Errorf("claim on a bound token = %v, want forbidden", err)
		}
		if n := count(t, `SELECT count(*) FROM preauthorized_enrollment_authorization_uses WHERE authorization_id=$1`, tokens[0].ID); n != 0 {
			t.Errorf("a bound token gained %d uses, want none", n)
		}
		setBinding(t, tokens[0].ID, nil)
		if created, err := service.InitiatePreauthorized(ctx, mac.input); err != nil || !created.Created {
			t.Fatalf("claim on the unbound token: created=%t err=%v", created.Created, err)
		}
	})

	t.Run("completion", func(t *testing.T) {
		mac := newReusableDevice(t, "bound-after-proof", tokens[1].Capability)
		var err error
		if mac.created, err = service.InitiatePreauthorized(ctx, mac.input); err != nil || !mac.created.Created {
			t.Fatalf("initiate: created=%t err=%v", mac.created.Created, err)
		}
		if mac.prove(ctx, t, fixture) {
			t.Fatal("proof on an unbound token was refused")
		}
		policy := testEnrollmentPolicyRecorder()
		challenges := endpoint.NewClaimConsumptionChallengeService(pool, policy, nil)
		challengeRequest := endpoint.ClaimConsumptionChallengeRequest{
			ClaimID: mac.claimID(), SecretDigest: mac.secretDigest(t), UnsignedBody: platformPrefixProposalBody(),
		}

		setBinding(t, tokens[1].ID, &mac)
		if _, err := challenges.Issue(ctx, challengeRequest); !errors.Is(err, endpoint.ErrClaimUnavailable) {
			t.Errorf("completion challenge for a bound token = %v, want claim unavailable", err)
		}
		setBinding(t, tokens[1].ID, nil)
		challenge, err := challenges.Issue(ctx, challengeRequest)
		if err != nil {
			t.Fatalf("completion challenge for the unbound token: %v", err)
		}

		// Bind it again, so completion holds a live challenge and is refused by
		// its own check of the token.
		complete := func() (endpoint.ClaimCompletionResult, error) {
			return endpoint.NewClaimCompletionService(pool, audit.NewPostgresAppender(), policy).Complete(ctx,
				completionRequest(mac.claimID(), mac.secretDigest(t), fixedDigest(0x35)),
				floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch})
		}
		setBinding(t, tokens[1].ID, &mac)
		if completed, err := complete(); !errors.Is(err, endpoint.ErrClaimUnavailable) || completed.SessionToken != "" {
			t.Errorf("completion for a bound token = %v, want claim unavailable and no session", err)
		}
		if n := count(t, `SELECT count(*) FROM managed_endpoints`); n != 0 {
			t.Fatalf("a bound token enrolled %d devices, want none", n)
		}
		setBinding(t, tokens[1].ID, nil)
		if completed, err := complete(); err != nil || completed.CredentialState != endpoint.CredentialIssued {
			t.Fatalf("completion for the unbound token: state=%s err=%v", completed.CredentialState, err)
		}
	})
}
