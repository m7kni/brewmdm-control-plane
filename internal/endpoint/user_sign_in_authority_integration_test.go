package endpoint_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func TestGroupedPreauthorizationExcludesPortalBeforeLocking(t *testing.T) {
	t.Parallel()
	fixture := newUserSignInFixture(t)
	portal, err := fixture.mint(t)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := fixture.owner.List(t.Context(), fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: 1})
	if err != nil || len(listed.Items) != 1 {
		t.Fatalf("grouped positive fixture: %v", err)
	}
	groupedID, portalID := listed.Items[0].ID, portal.ID.String()
	lock, err := fixture.harness.AdminPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback(t.Context()) }()
	if _, err := lock.Exec(t.Context(), `SELECT id FROM preauthorized_enrollment_authorizations WHERE id=$1 FOR UPDATE`, portal.ID); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		call func(context.Context) error
	}{
		{"revoke", func(ctx context.Context) error {
			_, err := fixture.owner.Revoke(ctx, fixture.session, portalID)
			return err
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			if err := test.call(ctx); ctx.Err() != nil || !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentNotFound) {
				t.Errorf("portal authorisation did not return not found while its row was locked: %v (context: %v)", err, ctx.Err())
			}
		})
	}
	if n := fixture.count(t, `SELECT count(*) FROM preauthorized_enrollment_authorizations WHERE id IN ($1,$2) AND state='active' AND generation=1 AND revoked_at IS NULL`, groupedID, portalID); n != 2 {
		t.Errorf("grouped and portal rows still active and unchanged = %d, want 2", n)
	}
}

func TestPortalProofChallengeExpiresWhileWaitingForIdentity(t *testing.T) {
	t.Parallel()
	fixture := newUserSignInFixture(t)
	claim := fixture.claim(t)
	id := claim.Message["claimId"].(string)
	secret, err := base64.RawURLEncoding.DecodeString(claim.Message["claimSecret"].(string))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(secret)
	fixture.expirePortalDeadlineDuringWait(t,
		`SELECT id FROM users WHERE id=$1 FOR UPDATE`, []any{fixture.user},
		`UPDATE device_authentication_challenges AS challenge SET expires_at=clock_timestamp()+interval '8 seconds'
		 FROM device_enrollment_claims AS claim WHERE claim.id=$1 AND challenge.device_id=claim.reserved_device_id
		 AND challenge.key_id=claim.reserved_key_id AND challenge.purpose='preapproval' AND challenge.status='pending' RETURNING challenge.expires_at`, id,
		func(ctx context.Context) error {
			return store.WithTx(ctx, fixture.harness.MigrationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
				refused, err := endpoint.VerifyPendingClaimProofTransition(ctx, tx, endpoint.ClaimProofRequest{ClaimID: id, SecretDigest: digest[:], UnsignedBody: []byte(`{"proof":"synthetic"}`)}, acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)})
				if err == nil && !refused {
					return errors.New("expired challenge did not produce a terminal proof refusal")
				}
				return err
			})
		}, nil)
	if n := fixture.count(t, `SELECT count(*) FROM device_enrollment_approvals WHERE claim_id=$1`, id); n != 0 {
		t.Errorf("expired proof recorded %d approvals", n)
	}
	if n := fixture.count(t, `SELECT count(*) FROM preauthorized_enrollment_authorizations AS authz
	 JOIN preauthorized_enrollment_authorization_uses AS claim_use ON claim_use.authorization_id=authz.id
	 WHERE authz.user_sign_in_id=$1 AND authz.use_count=0 AND claim_use.claim_id=$2 AND claim_use.state='expired'`, fixture.signIn, id); n != 1 {
		t.Error("expired portal proof did not end its use without spending the token")
	}
}

func TestPortalCompletionAuthorizationExpiresWhileWaitingForQuota(t *testing.T) {
	t.Parallel()
	fixture := newUserSignInFixture(t)
	claim := fixture.claim(t)
	digest := consumeLifecycleClaimProofWithPool(t, fixture.harness.MigrationPool(), claim)
	id := claim.Message["claimId"].(string)
	policy := testEnrollmentPolicyRecorder()
	challenge, err := endpoint.NewClaimConsumptionChallengeService(fixture.harness.MigrationPool(), policy, nil).Issue(t.Context(), endpoint.ClaimConsumptionChallengeRequest{ClaimID: id, SecretDigest: digest, UnsignedBody: platformPrefixProposalBody()})
	if err != nil {
		t.Fatalf("issue completion challenge: %v", err)
	}
	fixture.expirePortalDeadlineDuringWait(t,
		`SELECT pg_advisory_xact_lock(hashtextextended('account-endpoints',0))`, nil,
		`UPDATE preauthorized_enrollment_authorizations SET expires_at=clock_timestamp()+interval '8 seconds' WHERE user_sign_in_id=$1 RETURNING expires_at`, fixture.signIn,
		func(ctx context.Context) error {
			service := endpoint.NewClaimCompletionService(fixture.harness.MigrationPool(), audit.NewPostgresAppender(), policy)
			result, err := service.Complete(ctx, completionRequest(id, digest, fixedDigest(0x47)), floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch})
			if result.SessionToken != "" || result.CredentialState == endpoint.CredentialIssued {
				return errors.New("expired authorisation returned a device credential")
			}
			return err
		}, endpoint.ErrClaimUnavailable)
	if fixture.count(t, `SELECT count(*) FROM managed_endpoints`) != 0 || fixture.count(t, `SELECT count(*) FROM device_sessions`) != 0 {
		t.Error("expired completion persisted an endpoint or device session")
	}
}

func TestPortalConsumptionChallengeDoesNotReplaceSlotAfterPolicyLockExpiry(t *testing.T) {
	t.Parallel()
	fixture := newUserSignInFixture(t)
	claim := fixture.claim(t)
	digest := consumeLifecycleClaimProofWithPool(t, fixture.harness.MigrationPool(), claim)
	request := endpoint.ClaimConsumptionChallengeRequest{ClaimID: claim.Message["claimId"].(string), SecretDigest: digest, UnsignedBody: platformPrefixProposalBody()}
	pool := fixture.harness.MigrationPool()
	if _, err := pool.Exec(t.Context(), `UPDATE brewmdm_instance_identity SET public_origin='https://control.example.test' WHERE singleton`); err != nil {
		t.Fatalf("bind policy origin: %v", err)
	}
	wrappingKey := sha256.Sum256([]byte("synthetic-portal-policy-lock"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, wrappingKey[:])
	if err != nil {
		t.Fatal(err)
	}
	service := endpoint.NewClaimConsumptionChallengeService(pool, policy.NewService(pool, keys, audit.NewPostgresAppender()), nil)
	first, err := service.Issue(t.Context(), request)
	if err != nil || first.ChallengeID == "" {
		t.Fatalf("issue initial live challenge: %v", err)
	}
	fixture.expirePortalDeadlineDuringWait(t,
		`SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.policy_state/v1',0)), singleton FROM policy_state WHERE singleton FOR UPDATE`, nil,
		`UPDATE preauthorized_enrollment_authorizations SET expires_at=clock_timestamp()+interval '8 seconds' WHERE user_sign_in_id=$1 RETURNING expires_at`, fixture.signIn,
		func(ctx context.Context) error {
			challenge, err := service.Issue(ctx, request)
			if challenge.ChallengeID != "" || challenge.Challenge != "" || len(challenge.ChallengeDigest) != 0 {
				return errors.New("expired authorisation returned replacement challenge material")
			}
			return err
		}, endpoint.ErrClaimUnavailable)
	if n := fixture.count(t, `SELECT count(*) FROM device_authentication_challenges WHERE device_id=$1 AND key_id=$2 AND purpose='claim-consumption'`, first.DeviceID, first.KeyID); n != 1 {
		t.Errorf("challenge slots after refusal = %d, want only the original", n)
	}
	if n := fixture.count(t, `SELECT count(*) FROM device_authentication_challenges WHERE id=$1 AND status='pending' AND consumed_at IS NULL AND challenge_digest=$2 AND body_digest=$3`, first.ChallengeID, first.ChallengeDigest, first.BodyDigest); n != 1 {
		t.Error("post-lock refusal changed the original pending challenge")
	}
}

type portalProofVerifierFunc func(context.Context, endpoint.ProofExpectation) error

func (verify portalProofVerifierFunc) Verify(ctx context.Context, expectation endpoint.ProofExpectation) error {
	return verify(ctx, expectation)
}

func TestPortalVerifiedProofExpiryCommitsTerminalReadback(t *testing.T) {
	t.Parallel()
	fixture := newUserSignInFixture(t)
	claim := fixture.claim(t)
	id := claim.Message["claimId"].(string)
	secret, err := base64.RawURLEncoding.DecodeString(claim.Message["claimSecret"].(string))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(secret)
	const verifierLock = `SELECT pg_advisory_xact_lock(hashtextextended('synthetic-portal-proof-verifier',0))`
	fixture.expirePortalDeadlineDuringWait(t, verifierLock, nil,
		`UPDATE device_authentication_challenges AS challenge SET expires_at=clock_timestamp()+interval '8 seconds'
		 FROM device_enrollment_claims AS claim WHERE claim.id=$1 AND challenge.device_id=claim.reserved_device_id
		 AND challenge.key_id=claim.reserved_key_id AND challenge.purpose='preapproval' AND challenge.status='pending' RETURNING challenge.expires_at`, id,
		func(ctx context.Context) error {
			return store.WithTx(ctx, fixture.harness.MigrationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
				verifier := portalProofVerifierFunc(func(ctx context.Context, _ endpoint.ProofExpectation) error {
					// Verification succeeds only after the observed fixture lock wait.
					_, err := tx.Exec(ctx, verifierLock)
					return err
				})
				refused, err := endpoint.VerifyPendingClaimProofTransition(ctx, tx, endpoint.ClaimProofRequest{ClaimID: id, SecretDigest: digest[:], UnsignedBody: []byte(`{"proof":"synthetic"}`)}, verifier)
				if err != nil {
					return err
				}
				if !refused {
					return errors.New("late verified proof did not return a committable refusal")
				}
				return nil
			})
		}, nil)
	if n := fixture.count(t, `SELECT count(*) FROM device_enrollment_approvals WHERE claim_id=$1`, id); n != 0 {
		t.Errorf("late verified proof recorded %d approvals", n)
	}
	if n := fixture.count(t, `SELECT count(*) FROM preauthorized_enrollment_authorizations AS authz
	 JOIN preauthorized_enrollment_authorization_uses AS claim_use ON claim_use.authorization_id=authz.id
	 WHERE authz.user_sign_in_id=$1 AND authz.use_count=0
	 AND claim_use.claim_id=$2 AND claim_use.state='expired' AND claim_use.key_possession_verified_at IS NULL`, fixture.signIn, id); n != 1 {
		t.Error("late proof did not persist the same terminal refusal as identity-lock expiry")
	}
	if n := fixture.count(t, `SELECT count(*) FROM preauthorized_enrollment_prepare_audit_events AS event
	 JOIN preauthorized_enrollment_authorization_uses AS claim_use ON claim_use.id=event.authorization_use_id AND claim_use.authorization_id=event.authorization_id
	 WHERE claim_use.claim_id=$1 AND event.event_type='expired'
	 AND (to_jsonb(event) - ARRAY['id','authorization_id','authorization_use_id','event_type','occurred_at'])='{}'::jsonb`, id); n != 1 {
		t.Errorf("closed expiry audit facts = %d, want one", n)
	}
	if n := fixture.count(t, `SELECT count(*) FROM preauthorized_enrollment_prepare_audit_events AS event
	 JOIN preauthorized_enrollment_authorization_uses AS claim_use ON claim_use.id=event.authorization_use_id
	 WHERE claim_use.claim_id=$1 AND event.event_type IN ('key-possession-verified','consumed')`, id); n != 0 {
		t.Errorf("late proof recorded %d success facts", n)
	}
}

// expirePortalDeadlineDuringWait proves PostgreSQL is blocking the call before
// its deadline, then holds the blocker until the actual database deadline.
func (fixture userSignInFixture) expirePortalDeadlineDuringWait(t *testing.T, lockSQL string, lockArgs []any, expirySQL string, expiryArg any, operation func(context.Context) error, want error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	observer := fixture.harness.AdminPool()
	locker, err := observer.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = locker.Rollback(t.Context()) }()
	var pid int32
	if err := locker.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err := locker.Exec(ctx, lockSQL, lockArgs...); err != nil {
		t.Fatal(err)
	}
	var deadline time.Time
	if err := observer.QueryRow(ctx, expirySQL, expiryArg).Scan(&deadline); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- operation(ctx) }()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting, stillLive bool
		if err := observer.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))), clock_timestamp()<$2`, pid, deadline).Scan(&waiting, &stillLive); err != nil {
			t.Fatal(err)
		}
		if !stillLive {
			t.Fatal("fixture deadline passed before observing a live lock wait")
		}
		if waiting {
			break
		}
		select {
		case err := <-result:
			t.Fatalf("operation did not reach the held lock: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	if _, err := locker.Exec(ctx, `SELECT pg_sleep_until($1)`, deadline); err != nil {
		t.Fatal(err)
	}
	if err := locker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, want) {
			t.Errorf("after the observed wait: got %v, want %v", err, want)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
