package endpoint_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
	"os"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type floorBoundEnrollmentCommitmentVerifier struct {
	authorityVersion int64
	policyEpoch      *int64
}

func (verifier floorBoundEnrollmentCommitmentVerifier) VerifyEnrollmentCommitment(_ context.Context, expected endpoint.EnrollmentCommitmentExpectation) error {
	if expected.Commitment.DeviceAuthorityVersion != verifier.authorityVersion || expected.Commitment.ExpectedPolicyKeyEpoch == nil || verifier.policyEpoch == nil || *expected.Commitment.ExpectedPolicyKeyEpoch != *verifier.policyEpoch {
		return errors.New("signed enrollment commitment drifted")
	}
	return nil
}

type signalingEnrollmentPolicyRecorder struct {
	delegate endpoint.EnrollmentPolicyRecorder
	locking  chan struct{}
}

func (recorder *signalingEnrollmentPolicyRecorder) LockEnrollmentPolicyCommitment(ctx context.Context, tx pgx.Tx) (*int64, error) {
	close(recorder.locking)
	return recorder.delegate.LockEnrollmentPolicyCommitment(ctx, tx)
}

func (recorder *signalingEnrollmentPolicyRecorder) RecordEnrollmentPolicyBootstrap(ctx context.Context, tx pgx.Tx, deviceID, keyID, sessionID string, expected endpoint.EnrollmentPolicyCommitment) (endpoint.EnrollmentPolicyCommitment, error) {
	return recorder.delegate.RecordEnrollmentPolicyBootstrap(ctx, tx, deviceID, keyID, sessionID, expected)
}

func TestClaimConsumptionChallengeIsServerOwnedAndReplacesExactlyOneActiveSlot(t *testing.T) {
	t.Parallel()
	harness := startEndpointPlatformSchema(t)
	ctx := context.Background()
	ownerID, ownerSessionID := seedOwnerSession(ctx, t, harness)
	claimID, secretDigest, locatorDigest := seedProofVerifiedClaim(ctx, t, harness)
	approveClaim(ctx, t, harness, ownerID, ownerSessionID, claimID, locatorDigest)

	body := platformPrefixProposalBody()
	firstService := endpoint.NewClaimConsumptionChallengeService(
		harness.ApplicationPool(),
		testEnrollmentPolicyRecorder(),
		challengeRandomSource(1, 2),
	)
	first, err := firstService.Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{
		ClaimID: claimID, SecretDigest: endpoint.ClaimSecretDigest(secretDigest), UnsignedBody: body,
	})
	if err != nil {
		t.Fatalf("Issue() first challenge: %v", err)
	}
	rawChallenge, err := base64.RawURLEncoding.DecodeString(first.Challenge)
	if err != nil || len(rawChallenge) != int(enrollmentcommitment.DeviceEnrollmentCommitmentV1ChallengeBytes) {
		t.Fatalf("issued challenge is not protocol-sized canonical material: len=%d err=%v", len(rawChallenge), err)
	}
	wantChallengeDigest := sha256.Sum256(rawChallenge)
	wantBodyDigest := sha256.Sum256(body)
	if !bytes.Equal(first.ChallengeDigest, wantChallengeDigest[:]) || !bytes.Equal(first.BodyDigest, wantBodyDigest[:]) {
		t.Fatal("issued challenge digests were not derived from exact server material and request bytes")
	}
	if first.InstanceID == "" || first.DeviceID == "" || first.KeyID == "" {
		t.Fatalf("issued challenge omitted locked authority: %#v", first)
	}
	if first.Platform != "macos" || first.HomebrewPrefix != "/opt/homebrew" {
		t.Fatalf("issued challenge platform binding = %q/%q", first.Platform, first.HomebrewPrefix)
	}
	var proposedAuthorityVersion int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT proposed_device_authority_version FROM device_enrollment_claims WHERE id=$1`, claimID).Scan(&proposedAuthorityVersion); err != nil {
		t.Fatalf("read PostgreSQL authority floor: %v", err)
	}
	if first.DeviceAuthorityVersion != proposedAuthorityVersion || first.ExpectedPolicyKeyEpoch == nil || *first.ExpectedPolicyKeyEpoch <= 0 {
		t.Fatalf("issued commitment floors authority=%d epoch=%v, want PostgreSQL authority=%d and present epoch", first.DeviceAuthorityVersion, first.ExpectedPolicyKeyEpoch, proposedAuthorityVersion)
	}
	if got, want := first.ExpiresAt.Sub(first.IssuedAt), time.Duration(deviceauthv2.DeviceAuthenticationV2ClaimConsumptionChallengeLifetimeSeconds)*time.Second; got != want {
		t.Fatalf("challenge lifetime = %v, want generated protocol lifetime %v", got, want)
	}
	var storedInstanceID, purpose, status, storedPlatform, storedPrefix string
	var storedChallengeDigest, storedBodyDigest []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT identity_record.instance_id, challenge.purpose, challenge.status, challenge.platform, challenge.homebrew_prefix,
		       challenge.challenge_digest, challenge.body_digest
		FROM device_authentication_challenges AS challenge
		JOIN brewmdm_instance_identity AS identity_record ON identity_record.singleton
		WHERE challenge.id = $1`, first.ChallengeID).Scan(
		&storedInstanceID, &purpose, &status, &storedPlatform, &storedPrefix, &storedChallengeDigest, &storedBodyDigest,
	); err != nil {
		t.Fatalf("read issued claim-consumption challenge: %v", err)
	}
	if storedInstanceID != first.InstanceID || purpose != "claim-consumption" || status != "pending" || storedPlatform != first.Platform || storedPrefix != first.HomebrewPrefix || !bytes.Equal(storedChallengeDigest, wantChallengeDigest[:]) || !bytes.Equal(storedBodyDigest, wantBodyDigest[:]) {
		t.Fatalf("stored challenge authority drifted: instance=%q purpose=%q status=%q", storedInstanceID, purpose, status)
	}

	secondService := endpoint.NewClaimConsumptionChallengeService(
		harness.ApplicationPool(),
		testEnrollmentPolicyRecorder(),
		challengeRandomSource(3, 4),
	)
	second, err := secondService.Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{
		ClaimID: claimID, SecretDigest: endpoint.ClaimSecretDigest(secretDigest), UnsignedBody: body,
	})
	if err != nil {
		t.Fatalf("Issue() replacement challenge: %v", err)
	}
	if second.ChallengeID == first.ChallengeID || second.Challenge == first.Challenge {
		t.Fatal("replacement reused server challenge authority")
	}
	var pending, replaced int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE status = 'pending'), count(*) FILTER (WHERE status = 'replaced' AND consumed_at IS NOT NULL)
		FROM device_authentication_challenges
		WHERE device_id = $1 AND key_id = $2 AND purpose = 'claim-consumption'`, first.DeviceID, first.KeyID).Scan(&pending, &replaced); err != nil {
		t.Fatalf("count claim-consumption challenge slots: %v", err)
	}
	if pending != 1 || replaced != 1 {
		t.Fatalf("challenge slots pending=%d replaced=%d, want 1/1", pending, replaced)
	}
}

func TestClaimConsumptionChallengeRejectsInvalidPlatformProposalBeforePersistence(t *testing.T) {
	t.Parallel()
	harness := startEndpointPlatformSchema(t)
	ctx := context.Background()
	ownerID, ownerSessionID := seedOwnerSession(ctx, t, harness)
	claimID, secretDigest, locatorDigest := seedProofVerifiedClaim(ctx, t, harness)
	approveClaim(ctx, t, harness, ownerID, ownerSessionID, claimID, locatorDigest)

	service := endpoint.NewClaimConsumptionChallengeService(harness.ApplicationPool(), testEnrollmentPolicyRecorder(), challengeRandomSource(5, 6))
	if _, err := service.Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{ClaimID: claimID, SecretDigest: endpoint.ClaimSecretDigest(secretDigest), UnsignedBody: []byte(`{"platform":"macos"}`)}); !errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatalf("Issue() invalid platform proposal = %v, want unavailable", err)
	}
	var challenges int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_authentication_challenges WHERE purpose = 'claim-consumption'`).Scan(&challenges); err != nil {
		t.Fatal(err)
	}
	if challenges != 0 {
		t.Fatalf("invalid platform proposal persisted %d challenge(s)", challenges)
	}
}

func TestLinuxEnrollmentBindingIsRefusedWithoutStateMutation(t *testing.T) {
	t.Parallel()
	harness := startEndpointPlatformSchema(t)
	ctx := context.Background()
	ownerID, ownerSessionID := seedOwnerSession(ctx, t, harness)
	claimID, secretDigest, locatorDigest := seedProofVerifiedClaim(ctx, t, harness)
	approveClaim(ctx, t, harness, ownerID, ownerSessionID, claimID, locatorDigest)

	service := endpoint.NewClaimConsumptionChallengeService(harness.ApplicationPool(), testEnrollmentPolicyRecorder(), challengeRandomSource(6, 7))
	linuxProposal := []byte(`{"homebrewPrefix":"/home/linuxbrew/.linuxbrew","platform":"linux"}`)
	if _, err := service.Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{ClaimID: claimID, SecretDigest: endpoint.ClaimSecretDigest(secretDigest), UnsignedBody: linuxProposal}); !errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatalf("Issue() Linux proposal = %v, want unavailable", err)
	}
	assertEnrollmentBindingEffects(ctx, t, harness, claimID, 0, 0, 0, 0, "approved")

	var deviceID, keyID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT reserved_device_id, reserved_key_id FROM device_enrollment_claims WHERE id = $1`, claimID).Scan(&deviceID, &keyID); err != nil {
		t.Fatal(err)
	}
	challengeID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_authentication_challenges (
			id, device_id, key_id, challenge_digest, body_digest, platform, homebrew_prefix,
			purpose, status, issued_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, 'linux', '/home/linuxbrew/.linuxbrew', 'claim-consumption', 'pending', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		challengeID, deviceID, keyID, []byte("linux-challenge"), []byte("linux-body")); err != nil {
		t.Fatalf("seed Linux claim-consumption binding: %v", err)
	}
	completion := endpoint.NewClaimCompletionService(harness.ApplicationPool(), audit.NewPostgresAppender(), testEnrollmentPolicyRecorder())
	if _, err := completion.Complete(ctx, completionRequest(claimID, secretDigest, fixedDigest(13)), floorBoundEnrollmentCommitmentVerifier{authorityVersion: 1, policyEpoch: int64Pointer(1)}); !errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatalf("Complete() Linux binding = %v, want unavailable", err)
	}
	assertEnrollmentBindingEffects(ctx, t, harness, claimID, 1, 0, 0, 0, "approved")
	var challengeStatus string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT status FROM device_authentication_challenges WHERE id = $1`, challengeID).Scan(&challengeStatus); err != nil {
		t.Fatal(err)
	}
	if challengeStatus != "pending" {
		t.Fatalf("Linux challenge status=%q, want pending", challengeStatus)
	}
}

func TestClaimConsumptionRequiresMacOSCustody(t *testing.T) {
	t.Parallel()
	harness := startEndpointPlatformSchema(t)
	ctx := context.Background()
	ownerID, ownerSessionID := seedOwnerSession(ctx, t, harness)
	claimID, secretDigest, locatorDigest := seedProofVerifiedClaim(ctx, t, harness)
	approveClaim(ctx, t, harness, ownerID, ownerSessionID, claimID, locatorDigest)
	if _, err := harness.MigrationPool().Exec(ctx, `ALTER TABLE device_enrollment_claims DROP CONSTRAINT device_enrollment_claims_device_identity_custody_check`); err != nil {
		t.Fatalf("remove test-only custody constraint: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE device_enrollment_claims SET device_identity_custody = 'unavailable-linux-custody/v1' WHERE id = $1`, claimID); err != nil {
		t.Fatalf("seed non-macOS custody: %v", err)
	}
	service := endpoint.NewClaimConsumptionChallengeService(harness.ApplicationPool(), testEnrollmentPolicyRecorder(), challengeRandomSource(8, 9))
	if _, err := service.Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{ClaimID: claimID, SecretDigest: endpoint.ClaimSecretDigest(secretDigest), UnsignedBody: platformPrefixProposalBody()}); !errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatalf("Issue() non-macOS custody = %v, want unavailable", err)
	}
	assertEnrollmentBindingEffects(ctx, t, harness, claimID, 0, 0, 0, 0, "approved")
	var deviceID, keyID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT reserved_device_id, reserved_key_id FROM device_enrollment_claims WHERE id = $1`, claimID).Scan(&deviceID, &keyID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_authentication_challenges (
			id, device_id, key_id, challenge_digest, body_digest, platform, homebrew_prefix,
			purpose, status, issued_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, 'macos', '/opt/homebrew', 'claim-consumption', 'pending', clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		uuid.NewString(), deviceID, keyID, []byte("macos-challenge"), []byte("macos-body")); err != nil {
		t.Fatalf("seed macOS claim-consumption binding: %v", err)
	}
	completion := endpoint.NewClaimCompletionService(harness.ApplicationPool(), audit.NewPostgresAppender(), testEnrollmentPolicyRecorder())
	if _, err := completion.Complete(ctx, completionRequest(claimID, secretDigest, fixedDigest(14)), floorBoundEnrollmentCommitmentVerifier{authorityVersion: 1, policyEpoch: int64Pointer(1)}); !errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatalf("Complete() non-macOS custody = %v, want unavailable", err)
	}
	assertEnrollmentBindingEffects(ctx, t, harness, claimID, 1, 0, 0, 0, "approved")
}

func TestClaimConsumptionChallengeReplacementRollsBackOnPersistenceFailure(t *testing.T) {
	t.Parallel()
	harness := startEndpointPlatformSchema(t)
	ctx := context.Background()
	ownerID, ownerSessionID := seedOwnerSession(ctx, t, harness)
	claimID, secretDigest, locatorDigest := seedProofVerifiedClaim(ctx, t, harness)
	approveClaim(ctx, t, harness, ownerID, ownerSessionID, claimID, locatorDigest)
	request := endpoint.ClaimConsumptionChallengeRequest{
		ClaimID: claimID, SecretDigest: endpoint.ClaimSecretDigest(secretDigest), UnsignedBody: platformPrefixProposalBody(),
	}
	firstService := endpoint.NewClaimConsumptionChallengeService(harness.ApplicationPool(), testEnrollmentPolicyRecorder(), challengeRandomSource(5, 6))
	first, err := firstService.Issue(ctx, request)
	if err != nil {
		t.Fatalf("Issue() first challenge: %v", err)
	}
	collidingService := endpoint.NewClaimConsumptionChallengeService(harness.ApplicationPool(), testEnrollmentPolicyRecorder(), challengeRandomSource(5, 7))
	// The agent must try again after a write that failed (#4812).
	if _, err := collidingService.Issue(ctx, request); err == nil || errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatalf("Issue() persistence collision = %v, want a fault and no refusal", err)
	}
	var status string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT status FROM device_authentication_challenges WHERE id = $1`, first.ChallengeID).Scan(&status); err != nil {
		t.Fatalf("read challenge after rolled-back replacement: %v", err)
	}
	if status != "pending" {
		t.Fatalf("failed replacement left original challenge %q, want pending", status)
	}
}

func TestFreshPolicyAuthorityRollsBackWhenChallengeMaterialFails(t *testing.T) {
	t.Parallel()
	harness := startEndpointPolicySchema(t)
	ctx := context.Background()
	ownerID, ownerSessionID := seedOwnerSession(ctx, t, harness)
	claimID, secretDigest, locatorDigest := seedProofVerifiedClaim(ctx, t, harness)
	approveClaim(ctx, t, harness, ownerID, ownerSessionID, claimID, locatorDigest)
	wrappingKey := sha256.Sum256([]byte("challenge-root-rollback"))
	provider, err := policy.NewStaticWrappingKeyProvider(1, wrappingKey[:])
	if err != nil {
		t.Fatal(err)
	}
	policyService := policy.NewService(harness.ApplicationPool(), provider, audit.NewPostgresAppender())
	service := endpoint.NewClaimConsumptionChallengeService(
		harness.ApplicationPool(), policyService, bytes.NewReader(bytes.Repeat([]byte{1}, 16)),
	)
	request := endpoint.ClaimConsumptionChallengeRequest{
		ClaimID: claimID, SecretDigest: endpoint.ClaimSecretDigest(secretDigest), UnsignedBody: platformPrefixProposalBody(),
	}
	if _, err := service.Issue(ctx, request); !errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatalf("Issue() exhausted random source = %v, want unavailable", err)
	}
	assertFreshPolicyChallengeState(ctx, t, harness, claimID, 0, 0, 0, "approved")
}

func TestFreshPolicyAuthorityFailsClosedWithoutWrappingKey(t *testing.T) {
	t.Parallel()
	harness := startEndpointPolicySchema(t)
	ctx := context.Background()
	ownerID, ownerSessionID := seedOwnerSession(ctx, t, harness)
	claimID, secretDigest, locatorDigest := seedProofVerifiedClaim(ctx, t, harness)
	approveClaim(ctx, t, harness, ownerID, ownerSessionID, claimID, locatorDigest)
	service := endpoint.NewClaimConsumptionChallengeService(
		harness.ApplicationPool(), policy.NewService(harness.ApplicationPool(), nil, audit.NewPostgresAppender()), challengeRandomSource(6, 7),
	)
	request := endpoint.ClaimConsumptionChallengeRequest{
		ClaimID: claimID, SecretDigest: endpoint.ClaimSecretDigest(secretDigest), UnsignedBody: platformPrefixProposalBody(),
	}
	// A key the server cannot use says nothing about the claim (#4812).
	if _, err := service.Issue(ctx, request); err == nil || errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatalf("Issue() without wrapping key = %v, want a fault and no refusal", err)
	}
	assertFreshPolicyChallengeState(ctx, t, harness, claimID, 0, 0, 0, "approved")
}

func TestConcurrentFirstClaimsShareOnePolicyAuthority(t *testing.T) {
	t.Parallel()
	harness := startEndpointPolicySchema(t)
	ctx := context.Background()
	ownerID, ownerSessionID := seedOwnerSession(ctx, t, harness)
	type claimFixture struct {
		claimID      string
		secretDigest []byte
		random       *bytes.Reader
	}
	claims := make([]claimFixture, 0, 2)
	for index := byte(1); index <= 2; index++ {
		claimID, secretDigest, locatorDigest := seedProofVerifiedClaim(ctx, t, harness)
		approveClaim(ctx, t, harness, ownerID, ownerSessionID, claimID, locatorDigest)
		claims = append(claims, claimFixture{claimID: claimID, secretDigest: secretDigest, random: challengeRandomSource(20+index, 30+index)})
	}
	wrappingKey := sha256.Sum256([]byte("concurrent-first-enrollment-claims"))
	provider, err := policy.NewStaticWrappingKeyProvider(1, wrappingKey[:])
	if err != nil {
		t.Fatal(err)
	}
	policyService := policy.NewService(harness.ApplicationPool(), provider, audit.NewPostgresAppender())
	type outcome struct {
		challenge endpoint.ClaimConsumptionChallenge
		err       error
	}
	outcomes := make(chan outcome, len(claims))
	start := make(chan struct{})
	var wait sync.WaitGroup
	for _, claim := range claims {
		claim := claim
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			challenge, err := endpoint.NewClaimConsumptionChallengeService(harness.ApplicationPool(), policyService, claim.random).Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{
				ClaimID: claim.claimID, SecretDigest: endpoint.ClaimSecretDigest(claim.secretDigest), UnsignedBody: platformPrefixProposalBody(),
			})
			outcomes <- outcome{challenge: challenge, err: err}
		}()
	}
	close(start)
	wait.Wait()
	close(outcomes)
	for result := range outcomes {
		if result.err != nil || result.challenge.ExpectedPolicyKeyEpoch == nil || *result.challenge.ExpectedPolicyKeyEpoch != 1 {
			t.Fatalf("concurrent Issue() challenge=%#v err=%v", result.challenge, result.err)
		}
	}
	var roots, challenges int
	var activeEpoch, baselineRevision int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM policy_signing_roots), active_signing_epoch, current_baseline_revision, (SELECT count(*) FROM device_authentication_challenges WHERE purpose='claim-consumption' AND status='pending') FROM policy_state WHERE singleton`).Scan(&roots, &activeEpoch, &baselineRevision, &challenges); err != nil {
		t.Fatal(err)
	}
	if roots != 1 || activeEpoch != 1 || baselineRevision != 0 || challenges != 2 {
		t.Fatalf("concurrent first authority roots=%d active=%d baseline=%d challenges=%d", roots, activeEpoch, baselineRevision, challenges)
	}
}

func TestUnauthorizedClaimsDoNotCreatePolicyAuthority(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		expired bool
	}{
		{name: "unapproved"},
		{name: "expired approved", expired: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			harness := startEndpointPolicySchema(t)
			ctx := context.Background()
			var claimID string
			var secretDigest []byte
			if test.expired {
				expiredClaimID, expiredSecretDigest, locatorDigest := seedProofVerifiedClaim(ctx, t, harness)
				claimID, secretDigest = expiredClaimID, expiredSecretDigest
				ownerID, ownerSessionID := seedOwnerSession(ctx, t, harness)
				approveClaim(ctx, t, harness, ownerID, ownerSessionID, claimID, locatorDigest)
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_enrollment_claims SET created_at=clock_timestamp() - interval '2 hours', expires_at=clock_timestamp() - interval '1 hour' WHERE id=$1`, claimID); err != nil {
					t.Fatal(err)
				}
			} else {
				claimID, secretDigest, _ = seedPendingClaim(ctx, t, harness)
			}
			wrappingKey := sha256.Sum256([]byte("unauthorized-policy-authority-" + test.name))
			provider, err := policy.NewStaticWrappingKeyProvider(1, wrappingKey[:])
			if err != nil {
				t.Fatal(err)
			}
			service := endpoint.NewClaimConsumptionChallengeService(harness.ApplicationPool(), policy.NewService(harness.ApplicationPool(), provider, audit.NewPostgresAppender()), challengeRandomSource(40, 41))
			if _, err := service.Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{ClaimID: claimID, SecretDigest: endpoint.ClaimSecretDigest(secretDigest), UnsignedBody: platformPrefixProposalBody()}); !errors.Is(err, endpoint.ErrClaimUnavailable) {
				t.Fatalf("Issue() = %v, want unavailable", err)
			}
			wantStatus := "pending"
			if test.expired {
				wantStatus = "approved"
			}
			assertFreshPolicyChallengeState(ctx, t, harness, claimID, 0, 0, 0, wantStatus)
		})
	}
}

func TestClaimChallengeAndCompletionRejectNilPolicyEpoch(t *testing.T) {
	t.Parallel()
	harness := startEndpointPlatformSchema(t)
	ctx := context.Background()
	ownerID, ownerSessionID := seedOwnerSession(ctx, t, harness)
	claimID, secretDigest, locatorDigest := seedProofVerifiedClaim(ctx, t, harness)
	approveClaim(ctx, t, harness, ownerID, ownerSessionID, claimID, locatorDigest)
	body := platformPrefixProposalBody()
	request := endpoint.ClaimConsumptionChallengeRequest{ClaimID: claimID, SecretDigest: endpoint.ClaimSecretDigest(secretDigest), UnsignedBody: body}
	if _, err := endpoint.NewClaimConsumptionChallengeService(harness.ApplicationPool(), enrollmentPolicyRecorder{nilEpoch: true}, challengeRandomSource(8, 9)).Issue(ctx, request); !errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatalf("Issue() nil policy epoch = %v, want unavailable", err)
	}
	var challenges int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_authentication_challenges WHERE purpose='claim-consumption'`).Scan(&challenges); err != nil {
		t.Fatal(err)
	}
	if challenges != 0 {
		t.Fatalf("nil policy epoch created %d challenges", challenges)
	}
	challenge, err := endpoint.NewClaimConsumptionChallengeService(harness.ApplicationPool(), testEnrollmentPolicyRecorder(), challengeRandomSource(10, 11)).Issue(ctx, request)
	if err != nil {
		t.Fatalf("Issue() setup challenge: %v", err)
	}
	completion := endpoint.NewClaimCompletionService(harness.ApplicationPool(), audit.NewPostgresAppender(), enrollmentPolicyRecorder{nilEpoch: true})
	result, err := completion.Complete(ctx, completionRequest(claimID, secretDigest, fixedDigest(12)), floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch})
	if !errors.Is(err, endpoint.ErrClaimUnavailable) || result.SessionToken != "" {
		t.Fatalf("Complete() nil policy epoch result=%#v err=%v", result, err)
	}
	var endpoints, sessions, receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM managed_endpoints), (SELECT count(*) FROM device_sessions), (SELECT count(*) FROM device_authority_receipts)`).Scan(&endpoints, &sessions, &receipts); err != nil {
		t.Fatal(err)
	}
	if endpoints != 0 || sessions != 0 || receipts != 0 {
		t.Fatalf("nil policy epoch effects endpoints=%d sessions=%d receipts=%d", endpoints, sessions, receipts)
	}
}

func TestClaimConsumptionChallengeRejectsExpiredOrUnapprovedClaimWithoutState(t *testing.T) {
	t.Parallel()
	harness := startEndpointPlatformSchema(t)
	ctx := context.Background()
	claimID, secretDigest, _ := seedPendingClaim(ctx, t, harness)
	service := endpoint.NewClaimConsumptionChallengeService(harness.ApplicationPool(), testEnrollmentPolicyRecorder(), challengeRandomSource(8, 9))
	request := endpoint.ClaimConsumptionChallengeRequest{
		ClaimID: claimID, SecretDigest: endpoint.ClaimSecretDigest(secretDigest), UnsignedBody: platformPrefixProposalBody(),
	}
	if _, err := service.Issue(ctx, request); !errors.Is(err, endpoint.ErrClaimUnavailable) {
		t.Fatalf("Issue() unapproved claim = %v, want generic unavailable", err)
	}
	var challenges int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_authentication_challenges WHERE purpose = 'claim-consumption'`).Scan(&challenges); err != nil {
		t.Fatalf("count unauthorized challenge state: %v", err)
	}
	if challenges != 0 {
		t.Fatalf("unauthorized challenge request created %d row(s)", challenges)
	}
}

func TestFreshEnrollmentCommitmentSurvivesPolicyActivationBeforeCompletion(t *testing.T) {
	t.Parallel()
	harness := startEndpointPolicySchema(t)
	ctx := context.Background()
	ownerID, ownerSessionID := seedOwnerSession(ctx, t, harness)
	claimID, secretDigest, locatorDigest := seedProofVerifiedClaim(ctx, t, harness)
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := deviceKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	keyFingerprint := sha256.Sum256(publicKey)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_enrollment_claims SET public_key=$2, key_fingerprint=$3 WHERE id=$1`, claimID, publicKey, keyFingerprint[:]); err != nil {
		t.Fatalf("bind real enrollment key: %v", err)
	}
	approveClaim(ctx, t, harness, ownerID, ownerSessionID, claimID, locatorDigest)
	wrappingKey := sha256.Sum256([]byte("enrollment-commitment-root-drift"))
	provider, err := policy.NewStaticWrappingKeyProvider(1, wrappingKey[:])
	if err != nil {
		t.Fatal(err)
	}
	policyService := policy.NewService(harness.ApplicationPool(), provider, audit.NewPostgresAppender())
	body := platformPrefixProposalBody()
	challenge, err := endpoint.NewClaimConsumptionChallengeService(harness.ApplicationPool(), policyService, challengeRandomSource(10, 11)).Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{ClaimID: claimID, SecretDigest: endpoint.ClaimSecretDigest(secretDigest), UnsignedBody: body})
	if err != nil || challenge.ExpectedPolicyKeyEpoch == nil || *challenge.ExpectedPolicyKeyEpoch != 1 {
		t.Fatalf("issue enrollment commitment challenge=%#v err=%v", challenge, err)
	}
	authoring, err := policy.NewAuthoringInput(protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}, protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open})
	if err != nil {
		t.Fatal(err)
	}
	idempotency := sha256.Sum256([]byte("policy-activation-after-fresh-commitment"))
	fingerprint := sha256.Sum256([]byte("policy-activation-after-fresh-commitment-request"))
	activation, err := policy.NewActivationRequest(ownerID, ownerSessionID, 0, endpoint.IdempotencyDigest(idempotency[:]), endpoint.RequestFingerprint(fingerprint[:]), authoring)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policyService.Activate(ctx, activation); err != nil {
		t.Fatalf("activate policy after fresh challenge: %v", err)
	}
	completion := endpoint.NewClaimCompletionService(harness.ApplicationPool(), audit.NewPostgresAppender(), policyService)
	request := completionRequest(claimID, secretDigest, []byte("policy-epoch-stable"))
	submission := signIssuedEnrollmentChallenge(t, deviceKey, challenge)
	result, err := completion.Complete(ctx, request, endpoint.NewEnrollmentCommitmentVerifier(submission))
	if err != nil || result.CredentialState != endpoint.CredentialIssued || result.SessionToken == "" || result.Receipt.ExpectedPolicyKeyEpoch == nil || *result.Receipt.ExpectedPolicyKeyEpoch != 1 {
		t.Fatalf("stable completion result=%#v err=%v", result, err)
	}
	var endpoints, entitlements, receipts, roots int
	var activeEpoch int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM managed_endpoints), (SELECT count(*) FROM policy_bootstrap_entitlements), (SELECT count(*) FROM device_authority_receipts), (SELECT count(*) FROM policy_signing_roots), active_signing_epoch FROM policy_state WHERE singleton`).Scan(&endpoints, &entitlements, &receipts, &roots, &activeEpoch); err != nil {
		t.Fatal(err)
	}
	if endpoints != 1 || entitlements != 1 || receipts != 1 || roots != 1 || activeEpoch != 1 {
		t.Fatalf("stable completion endpoints=%d entitlements=%d receipts=%d roots=%d active-epoch=%d", endpoints, entitlements, receipts, roots, activeEpoch)
	}
	var platform, prefix string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT platform, homebrew_prefix FROM managed_endpoints WHERE id = $1`, result.Receipt.DeviceID).Scan(&platform, &prefix); err != nil {
		t.Fatalf("read enrolled endpoint platform binding: %v", err)
	}
	if platform != challenge.Platform || prefix != challenge.HomebrewPrefix {
		t.Fatalf("enrolled endpoint platform binding=%q/%q, want %q/%q", platform, prefix, challenge.Platform, challenge.HomebrewPrefix)
	}
	assertClaimStatus(ctx, t, harness, claimID, "consumed")
}

func TestManagedEndpointPlatformPrefixIsImmutableAndLegacyRowsRemainUnclassified(t *testing.T) {
	t.Parallel()
	harness := startEndpointLegacyPlatformSchema(t)
	ctx := context.Background()
	endpointID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at)
		VALUES ($1, 'legacy endpoint', 'test', 'active', gen_random_uuid(), clock_timestamp())`, endpointID); err != nil {
		t.Fatalf("seed legacy endpoint: %v", err)
	}
	var platform, prefix pgtype.Text
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT platform, homebrew_prefix FROM managed_endpoints WHERE id = $1`, endpointID).Scan(&platform, &prefix); err != nil {
		t.Fatalf("read legacy endpoint platform binding: %v", err)
	}
	if platform.Valid || prefix.Valid {
		t.Fatalf("legacy endpoint fabricated platform binding: %#v/%#v", platform, prefix)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET platform = 'macos', homebrew_prefix = '/opt/homebrew' WHERE id = $1`, endpointID); err == nil {
		t.Fatal("application store changed immutable endpoint platform binding")
	}
}

func assertEnrollmentBindingEffects(ctx context.Context, t *testing.T, harness *testdb.Harness, claimID string, challenges, endpoints, sessions, receipts int, claimStatus string) {
	t.Helper()
	var gotChallenges, gotEndpoints, gotSessions, gotReceipts int
	var gotStatus string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM device_authentication_challenges WHERE purpose = 'claim-consumption'),
			(SELECT count(*) FROM managed_endpoints),
			(SELECT count(*) FROM device_sessions),
			(SELECT count(*) FROM device_authority_receipts),
			(SELECT status FROM device_enrollment_claims WHERE id = $1)`, claimID,
	).Scan(&gotChallenges, &gotEndpoints, &gotSessions, &gotReceipts, &gotStatus); err != nil {
		t.Fatal(err)
	}
	if gotChallenges != challenges || gotEndpoints != endpoints || gotSessions != sessions || gotReceipts != receipts || gotStatus != claimStatus {
		t.Fatalf("enrollment binding effects challenge/endpoint/session/receipt/status=%d/%d/%d/%d/%q, want %d/%d/%d/%d/%q", gotChallenges, gotEndpoints, gotSessions, gotReceipts, gotStatus, challenges, endpoints, sessions, receipts, claimStatus)
	}
}

func int64Pointer(value int64) *int64 { return &value }

func TestClaimCompletionRejectsAuthorityThatExpiresWhileWaitingForPolicyLock(t *testing.T) {
	t.Parallel()
	harness := startEndpointPolicySchema(t)
	ctx := context.Background()
	ownerID, ownerSessionID := seedOwnerSession(ctx, t, harness)
	claimID, secretDigest, locatorDigest := seedProofVerifiedClaim(ctx, t, harness)
	approveClaim(ctx, t, harness, ownerID, ownerSessionID, claimID, locatorDigest)

	wrappingKey := sha256.Sum256([]byte("enrollment-commitment-expiry-policy-lock"))
	provider, err := policy.NewStaticWrappingKeyProvider(1, wrappingKey[:])
	if err != nil {
		t.Fatal(err)
	}
	policyService := policy.NewService(harness.ApplicationPool(), provider, audit.NewPostgresAppender())
	challenge, err := endpoint.NewClaimConsumptionChallengeService(
		harness.ApplicationPool(), policyService, challengeRandomSource(12, 13),
	).Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{
		ClaimID: claimID, SecretDigest: endpoint.ClaimSecretDigest(secretDigest), UnsignedBody: platformPrefixProposalBody(),
	})
	if err != nil || challenge.ExpectedPolicyKeyEpoch == nil || *challenge.ExpectedPolicyKeyEpoch != 1 {
		t.Fatalf("issue enrollment commitment challenge=%#v err=%v", challenge, err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE device_enrollment_claims
		SET expires_at = clock_timestamp() + interval '1 second'
		WHERE id = $1`, claimID); err != nil {
		t.Fatalf("shorten enrollment claim lifetime: %v", err)
	}
	// The application role may not move a challenge's expiry.
	if _, err := harness.MigrationPool().Exec(ctx, `
		UPDATE device_authentication_challenges
		SET expires_at = clock_timestamp() + interval '1 second'
		WHERE id = $1`, challenge.ChallengeID); err != nil {
		t.Fatalf("shorten enrollment commitment lifetime: %v", err)
	}

	policyLock, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin held policy transaction: %v", err)
	}
	defer func() { _ = policyLock.Rollback(ctx) }()
	var activeEpoch int64
	if err := policyLock.QueryRow(ctx, `
		SELECT active_signing_epoch
		FROM policy_state
		WHERE singleton
		FOR UPDATE`).Scan(&activeEpoch); err != nil {
		t.Fatalf("hold policy state lock: %v", err)
	}

	locking := make(chan struct{})
	recorder := &signalingEnrollmentPolicyRecorder{delegate: policyService, locking: locking}
	completion := endpoint.NewClaimCompletionService(harness.ApplicationPool(), audit.NewPostgresAppender(), recorder)
	type completionOutcome struct {
		result endpoint.ClaimCompletionResult
		err    error
	}
	outcome := make(chan completionOutcome, 1)
	go func() {
		result, err := completion.Complete(
			ctx,
			completionRequest(claimID, secretDigest, []byte("expiry-while-policy-locked")),
			floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch},
		)
		outcome <- completionOutcome{result: result, err: err}
	}()

	<-locking
	waitForClaimExpiry(ctx, t, harness, claimID)
	if err := policyLock.Rollback(ctx); err != nil {
		t.Fatalf("release held policy state lock: %v", err)
	}
	completed := <-outcome
	if !errors.Is(completed.err, endpoint.ErrClaimUnavailable) || completed.result.SessionToken != "" {
		t.Fatalf("expired completion result=%#v err=%v", completed.result, completed.err)
	}

	var endpoints, sessions, entitlements, receipts, completionAudits int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM managed_endpoints),
			(SELECT count(*) FROM device_sessions),
			(SELECT count(*) FROM policy_bootstrap_entitlements),
			(SELECT count(*) FROM device_authority_receipts),
			(SELECT count(*) FROM audit_events WHERE event_type = 'device.enrollment.completed')`).Scan(
		&endpoints, &sessions, &entitlements, &receipts, &completionAudits,
	); err != nil {
		t.Fatalf("read expired completion effects: %v", err)
	}
	if endpoints != 0 || sessions != 0 || entitlements != 0 || receipts != 0 || completionAudits != 0 {
		t.Fatalf("expired completion effects endpoints=%d sessions=%d entitlements=%d receipts=%d audits=%d", endpoints, sessions, entitlements, receipts, completionAudits)
	}
	assertClaimStatus(ctx, t, harness, claimID, "approved")
}

func TestClaimChallengeRejectsAuthorityThatExpiresWhileWaitingForPolicyLock(t *testing.T) {
	t.Parallel()
	harness := startEndpointPolicySchema(t)
	ctx := context.Background()
	ownerID, ownerSessionID := seedOwnerSession(ctx, t, harness)
	claimID, secretDigest, locatorDigest := seedProofVerifiedClaim(ctx, t, harness)
	approveClaim(ctx, t, harness, ownerID, ownerSessionID, claimID, locatorDigest)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_enrollment_claims SET expires_at=clock_timestamp() + interval '1 second' WHERE id=$1`, claimID); err != nil {
		t.Fatalf("shorten enrollment claim lifetime: %v", err)
	}

	policyLock, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin held policy transaction: %v", err)
	}
	defer func() { _ = policyLock.Rollback(ctx) }()
	var activeEpoch int64
	if err := policyLock.QueryRow(ctx, `SELECT active_signing_epoch FROM policy_state WHERE singleton FOR UPDATE`).Scan(&activeEpoch); err != nil {
		t.Fatalf("hold policy state lock: %v", err)
	}
	wrappingKey := sha256.Sum256([]byte("challenge-expiry-policy-lock"))
	provider, err := policy.NewStaticWrappingKeyProvider(1, wrappingKey[:])
	if err != nil {
		t.Fatal(err)
	}
	locking := make(chan struct{})
	recorder := &signalingEnrollmentPolicyRecorder{delegate: policy.NewService(harness.ApplicationPool(), provider, audit.NewPostgresAppender()), locking: locking}
	type challengeOutcome struct {
		challenge endpoint.ClaimConsumptionChallenge
		err       error
	}
	outcome := make(chan challengeOutcome, 1)
	go func() {
		challenge, err := endpoint.NewClaimConsumptionChallengeService(harness.ApplicationPool(), recorder, challengeRandomSource(50, 51)).Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{
			ClaimID: claimID, SecretDigest: endpoint.ClaimSecretDigest(secretDigest), UnsignedBody: platformPrefixProposalBody(),
		})
		outcome <- challengeOutcome{challenge: challenge, err: err}
	}()

	<-locking
	waitForClaimExpiry(ctx, t, harness, claimID)
	if err := policyLock.Rollback(ctx); err != nil {
		t.Fatalf("release held policy state lock: %v", err)
	}
	completed := <-outcome
	if !errors.Is(completed.err, endpoint.ErrClaimUnavailable) || completed.challenge.Challenge != "" {
		t.Fatalf("expired challenge result=%#v err=%v", completed.challenge, completed.err)
	}
	assertFreshPolicyChallengeState(ctx, t, harness, claimID, 0, 0, 0, "approved")
}

func startEndpointPlatformSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	return startEndpointSchema(t)
}

// startEndpointLegacyPlatformSchema stops before platform binding became
// required, so a row without one can still exist. Nobody signs in against it.
func startEndpointLegacyPlatformSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000040_endpoint_device.sql", "000000000041_device_revocation.sql", "000000000070_oidc.sql", "000000000142_nonproduction_oidc_seed.sql", "000000000144_endpoint_platform_prefix.sql", "000000000169_enrollment_completion_refusal.sql"} {
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- static test-owned fragment names.
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	addReadinessStorage(t, files)
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build test schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

// The reduced enrolment schema does not install the MDM cohort sources.
func addReadinessStorage(t *testing.T, files fstest.MapFS) {
	t.Helper()
	const name = "000000001687_managed_script_readiness.sql"
	fragment, err := os.ReadFile("../../db/schema/" + name)
	if err != nil {
		t.Fatal(err)
	}
	storage, _, ok := bytes.Cut(fragment, []byte("\n-- Scripted attribute cohort source.\n"))
	if !ok {
		t.Fatal("missing readiness storage boundary")
	}
	files[name] = &fstest.MapFile{Data: storage}
}

func startEndpointPolicySchema(t *testing.T) *testdb.Harness {
	t.Helper()
	harness := startEndpointSchema(t)
	ctx := context.Background()
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin='https://control.example.test', agent_origin='https://control.example.test' WHERE singleton`); err != nil {
		t.Fatalf("bind policy origin: %v", err)
	}
	return harness
}

func challengeRandomSource(uuidByte, challengeByte byte) *bytes.Reader {
	material := append(bytes.Repeat([]byte{uuidByte}, 16), bytes.Repeat([]byte{challengeByte}, int(enrollmentcommitment.DeviceEnrollmentCommitmentV1ChallengeBytes))...)
	return bytes.NewReader(material)
}

func assertFreshPolicyChallengeState(ctx context.Context, t *testing.T, harness *testdb.Harness, claimID string, roots, activeEpoch, challenges int, claimStatus string) {
	t.Helper()
	var gotRoots, gotChallenges int
	var gotActiveEpoch int64
	var gotClaimStatus string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT (SELECT count(*) FROM policy_signing_roots), active_signing_epoch,
		       (SELECT count(*) FROM device_authentication_challenges WHERE purpose='claim-consumption'),
		       (SELECT status FROM device_enrollment_claims WHERE id=$1)
		FROM policy_state WHERE singleton`, claimID).Scan(&gotRoots, &gotActiveEpoch, &gotChallenges, &gotClaimStatus); err != nil {
		t.Fatal(err)
	}
	if gotRoots != roots || gotActiveEpoch != int64(activeEpoch) || gotChallenges != challenges || gotClaimStatus != claimStatus {
		t.Fatalf("fresh policy state roots=%d active=%d challenges=%d claim=%q, want %d/%d/%d/%q", gotRoots, gotActiveEpoch, gotChallenges, gotClaimStatus, roots, activeEpoch, challenges, claimStatus)
	}
}

func signIssuedEnrollmentChallenge(t *testing.T, key *ecdsa.PrivateKey, challenge endpoint.ClaimConsumptionChallenge) enrollmentcommitment.Submission {
	t.Helper()
	if challenge.ExpectedPolicyKeyEpoch == nil || *challenge.ExpectedPolicyKeyEpoch <= 0 || challenge.DeviceAuthorityVersion <= 0 || challenge.IssuedAt.Unix() < 0 || challenge.ExpiresAt.Unix() < 0 {
		t.Fatal("issued challenge omitted its policy epoch")
	}
	epoch := uint64(*challenge.ExpectedPolicyKeyEpoch) // #nosec G115 -- positive test fixture validated above.
	envelope := enrollmentcommitment.SignedEnvelope{
		ProtocolVersion:        uint8(enrollmentcommitment.DeviceEnrollmentCommitmentV1ProtocolVersion),
		InstanceID:             challenge.InstanceID,
		ProofKind:              enrollmentcommitment.DeviceEnrollmentCommitmentV1ProofKind,
		Challenge:              challenge.Challenge,
		ChallengeID:            challenge.ChallengeID,
		DeviceID:               challenge.DeviceID,
		KeyID:                  challenge.KeyID,
		DeviceAuthorityVersion: uint64(challenge.DeviceAuthorityVersion), // #nosec G115 -- positive test fixture validated above.
		ExpectedPolicyKeyEpoch: &epoch,
		Platform:               challenge.Platform,
		HomebrewPrefix:         challenge.HomebrewPrefix,
		Method:                 enrollmentcommitment.DeviceEnrollmentCommitmentV1Method,
		RegisteredRoute:        enrollmentcommitment.DeviceEnrollmentCommitmentV1RegisteredRoute,
		IssuedAt:               uint64(challenge.IssuedAt.Unix()),  // #nosec G115 -- non-negative test fixture validated above.
		ExpiresAt:              uint64(challenge.ExpiresAt.Unix()), // #nosec G115 -- non-negative test fixture validated above.
		BodyDigest:             base64.RawURLEncoding.EncodeToString(challenge.BodyDigest),
	}
	signed, err := enrollmentcommitment.BuildSignedBytes(envelope)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(signed)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(key.Params().N), 1)) > 0 {
		s.Sub(key.Params().N, s)
	}
	width := int(enrollmentcommitment.DeviceEnrollmentCommitmentV1SignatureBytes / 2)
	rawSignature := make([]byte, int(enrollmentcommitment.DeviceEnrollmentCommitmentV1SignatureBytes))
	r.FillBytes(rawSignature[:width])
	s.FillBytes(rawSignature[width:])
	return enrollmentcommitment.Submission{
		MessageType:            "enrollment-commitment-submission",
		ProtocolVersion:        envelope.ProtocolVersion,
		Challenge:              envelope.Challenge,
		ChallengeID:            envelope.ChallengeID,
		DeviceID:               envelope.DeviceID,
		KeyID:                  envelope.KeyID,
		DeviceAuthorityVersion: envelope.DeviceAuthorityVersion,
		ExpectedPolicyKeyEpoch: envelope.ExpectedPolicyKeyEpoch,
		Platform:               envelope.Platform,
		HomebrewPrefix:         envelope.HomebrewPrefix,
		BodyDigest:             envelope.BodyDigest,
		Signature:              base64.RawURLEncoding.EncodeToString(rawSignature),
	}
}

func platformPrefixProposalBody() []byte {
	return []byte(`{"homebrewPrefix":"/opt/homebrew","platform":"macos"}`)
}
