package endpoint_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
)

func TestPreauthorizedRecoveryEndsAfterAuthenticatedSessionOrRetirement(t *testing.T) {
	t.Parallel()
	for _, transition := range []string{"authenticated-session", "retirement"} {
		t.Run(transition, func(t *testing.T) {
			ctx := context.Background()
			fixture, _, prepare, authorizations := newPreparedLifecycleEnvironment(t, 1)
			pool := fixture.harness.ApplicationPool()
			coordinate := lifecycleCoordinate(t, authorizations[0])
			claim := initiateLifecycleClaim(t, prepare, coordinate)
			claimID := claim.Message["claimId"].(string)
			secret := consumeLifecycleClaimProof(t, fixture, claim)
			policy := testEnrollmentPolicyRecorder()
			challenge, err := endpoint.NewClaimConsumptionChallengeService(pool, policy, nil).Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{
				ClaimID: claimID, SecretDigest: secret, UnsignedBody: platformPrefixProposalBody(),
			})
			if err != nil {
				t.Fatal(err)
			}
			completion := endpoint.NewClaimCompletionService(pool, audit.NewPostgresAppender(), policy)
			input := completionRequest(claimID, secret, fixedDigest(0x61))
			completed, err := completion.Complete(ctx, input, floorBoundEnrollmentCommitmentVerifier{
				authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch,
			})
			if err != nil || completed.CredentialState != endpoint.CredentialIssued {
				t.Fatalf("enrolment completion: state=%s, err=%v", completed.CredentialState, err)
			}
			deviceID, keyID := completed.Receipt.DeviceID, completed.Receipt.KeyID
			if deviceID != claim.Message["deviceId"] || keyID != claim.Message["keyId"] {
				t.Fatal("completion changed the enrolment coordinates")
			}

			// Treat the completion response as lost. Even at the expiry boundary,
			// a replay returns the same receipt; it does not issue a bearer.
			var expiresAt time.Time
			if err := pool.QueryRow(ctx, `SELECT expires_at FROM preauthorized_enrollment_authorizations WHERE id=$1`, authorizations[0].ID).Scan(&expiresAt); err != nil {
				t.Fatal(err)
			}
			atExpiry := completion.WithTransactionClockForTest(transactionClockAt(expiresAt))
			assertRecovery := func(service *endpoint.ClaimCompletionService) {
				t.Helper()
				before := preauthorizedBoundaryVersions(t, fixture)
				replayed, err := service.Complete(ctx, input, unexpectedVerifier{t: t})
				if err != nil || replayed.CredentialState != endpoint.CredentialNotReissued || replayed.SessionToken != "" || !reflect.DeepEqual(replayed.Receipt, completed.Receipt) {
					t.Fatalf("exact completion replay changed the receipt or issued new authority: err=%v", err)
				}
				if after := preauthorizedBoundaryVersions(t, fixture); !reflect.DeepEqual(before, after) {
					t.Fatal("recovery changed persisted enrolment or audit state")
				}
			}
			assertRecovery(completion)
			assertRecovery(atExpiry)

			sweepAgedClaim := func() {
				t.Helper()
				agePreauthorizedClaim(t, fixture, claimID)
				maintenance := retention.NewService(pool, audit.NewRetentionMaintenanceAppender())
				if _, err := maintenance.Run(ctx, retention.RunInput{RunID: uuid.NewString(), Class: retention.TransientAuthDeviceState, Policy: recoveryRetentionPolicy{}}); err != nil {
					t.Fatalf("transient retention: %v", err)
				}
			}
			if transition == "retirement" {
				// Claim age is not the endpoint's acknowledgement.
				sweepAgedClaim()
				assertRecovery(atExpiry)
			}
			if transition == "authenticated-session" {
				challenge, err := device.NewAuthenticationChallengeService(pool, nil).Issue(ctx, device.AuthenticationChallengeRequest{
					UnsignedBody: []byte(`{"deviceId":"` + deviceID + `","keyId":"` + keyID + `"}`),
				})
				if err != nil {
					t.Fatal(err)
				}
				// An unsigned authentication challenge does not close recovery.
				assertRecovery(completion)
				authenticated, err := device.NewAuthenticationSessionService(pool, audit.NewPostgresAppender(), nil).Complete(ctx, device.AuthenticationSessionRequest{
					DeviceID: deviceID, KeyID: keyID, ChallengeID: challenge.ChallengeID,
					IdempotencyDigest: fixedDigest(0x62), UnsignedBody: []byte(`{"messageType":"proof-submission"}`),
				}, acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)})
				if err != nil || authenticated.CredentialState != endpoint.CredentialIssued || authenticated.Receipt.DeviceID != deviceID || authenticated.Receipt.KeyID != keyID {
					t.Fatalf("authenticated session did not use the enrolled endpoint/key: err=%v", err)
				}
			} else {
				retirement := device.NewOwnerRetirementService(pool, audit.NewPostgresAppender(), command.NewStore(pool), 1)
				if _, err := retirement.Retire(ctx, device.OwnerRetirementRequest{
					OwnerUserID: fixture.session.UserID, SessionID: fixture.session.ID, DeviceIDs: []string{deviceID},
					IdempotencyDigest: fixedDigest(0x63), RequestFingerprint: fixedDigest(0x64),
				}); err != nil {
					t.Fatalf("retire completed endpoint: %v", err)
				}
			}

			before := preauthorizedBoundaryVersions(t, fixture)
			if result, err := completion.Complete(ctx, input, unexpectedVerifier{t: t}); !errors.Is(err, endpoint.ErrClaimUnavailable) || !reflect.DeepEqual(result, endpoint.ClaimCompletionResult{}) {
				t.Errorf("completion replay did not refuse opaquely after %s: %v", transition, err)
			}
			if after := preauthorizedBoundaryVersions(t, fixture); !reflect.DeepEqual(before, after) {
				t.Fatal("refused recovery changed persisted enrolment or audit state")
			}
		})
	}
}
