package endpoint_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type agentPreauthConsumerFixture struct {
	t          *testing.T
	ctx        context.Context
	fixture    *preauthorizedEnrollmentFixture
	tokens     *apitoken.Service
	owner      *endpoint.PreauthorizedEnrollmentService
	prepare    *endpoint.PreauthorizedEnrollmentPrepareService
	credential apitoken.Minted
}

func newAgentPreauthConsumerFixture(t *testing.T) *agentPreauthConsumerFixture {
	t.Helper()
	ctx := context.Background()
	fixture := newPreauthorizedEnrollmentFixture(t)
	pool := fixture.harness.ApplicationPool()
	tokens, err := apitoken.NewServiceWithRateLimit(pool, apitoken.RateLimit{Requests: 1000, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	ownerService, err := endpoint.NewPreauthorizedEnrollmentService(pool, audit.NewPostgresAppender(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	prepareService, err := endpoint.NewPreauthorizedEnrollmentPrepareService(pool, 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := tokens.Mint(ctx, fixture.session, apitoken.MintInput{
		Name:      "agent-enrolment-fixture",
		Scopes:    []apitoken.Scope{apitoken.AgentOperations, apitoken.AgentEnrolmentPreauthorizations},
		ExpiresAt: time.Now().UTC().Add(2 * time.Hour),
		PreauthorizationGrant: &apitoken.PreauthorizationGrant{
			TargetGroupID:          fixture.groupID.String(),
			EndpointUpdateVariant:  "test",
			Placement:              nil,
			MaximumLifetimeSeconds: 3600,
		},
	})
	if err != nil {
		t.Fatalf("mint fixture agent credential: %v", err)
	}
	return &agentPreauthConsumerFixture{
		t: t, ctx: ctx, fixture: fixture, tokens: tokens, owner: ownerService,
		prepare: prepareService, credential: credential,
	}
}

func (f *agentPreauthConsumerFixture) mintOne(secret string) (endpoint.PreauthorizedEnrollmentAuthorization, auth.Session) {
	f.t.Helper()
	admitted, err := f.tokens.AdmitGrantedAgent(f.ctx, secret, "POST /api/v1/device-enrollment/preauthorizations", apitoken.AgentEnrolmentPreauthorizations)
	if err != nil {
		f.t.Fatalf("AdmitGrantedAgent: %v", err)
	}
	session := auth.Session{
		UserID: admitted.MintedByUserID,
		AgentGrant: &auth.AgentGrant{
			TokenID:    uuid.MustParse(admitted.TokenID),
			UseID:      admitted.UseID,
			Capability: authz.ApproveDeviceEnrollment,
		},
	}
	minted, err := f.owner.Mint(f.ctx, session, endpoint.PreauthorizedEnrollmentMintRequest{
		Count:                 1,
		EndpointUpdateVariant: "test",
		Placement:             nil,
		TargetGroupID:         f.fixture.groupID.String(),
		ExpiresAt:             time.Now().UTC().Add(30 * time.Minute),
		MaximumUses:           1,
	})
	if err != nil || len(minted.Authorizations) != 1 {
		f.t.Fatalf("agent Mint = %+v err=%v", minted, err)
	}
	return minted.Authorizations[0], session
}

// TestAgentPreauthorizedConsumptionLifecycle proves AC2 through the existing
// claim, proof, challenge and completion consumer:
// permitted issue and first use, replay refusal, expiry refusal, human
// revocation, credential revocation at every pre-consumption boundary, and
// preservation of already-consumed enrolments and same-receipt recovery.
func TestAgentPreauthorizedConsumptionLifecycle(t *testing.T) {
	t.Parallel()
	f := newAgentPreauthConsumerFixture(t)
	pool := f.fixture.harness.ApplicationPool()

	// 1. Permitted agent mint -> full single-use enrolment into target group.
	firstAuth, firstSession := f.mintOne(f.credential.Secret)
	// Reusing the same admitted agent_use_id for a second mint is refused.
	if _, err := f.owner.Mint(f.ctx, firstSession, endpoint.PreauthorizedEnrollmentMintRequest{
		Count: 1, EndpointUpdateVariant: "test", TargetGroupID: f.fixture.groupID.String(),
		ExpiresAt: time.Now().UTC().Add(30 * time.Minute), MaximumUses: 1,
	}); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("second Mint on same agent_use_id = %v, want ErrPreauthorizedEnrollmentForbidden", err)
	}

	coord := lifecycleCoordinate(t, firstAuth)
	claim := initiateLifecycleClaim(t, f.prepare, coord)
	secretDigest := consumeLifecycleClaimProof(t, f.fixture, claim)
	claimID := claim.Message["claimId"].(string)
	policy := testEnrollmentPolicyRecorder()
	challenge, err := endpoint.NewClaimConsumptionChallengeService(pool, policy, nil).Issue(f.ctx, endpoint.ClaimConsumptionChallengeRequest{
		ClaimID: claimID, SecretDigest: secretDigest, UnsignedBody: platformPrefixProposalBody(),
	})
	if err != nil {
		t.Fatalf("Issue completion challenge: %v", err)
	}
	completionSvc := endpoint.NewClaimCompletionService(pool, audit.NewPostgresAppender(), policy)
	idemDigest := fixedDigest(0x61)
	completed, err := completionSvc.Complete(f.ctx, completionRequest(claimID, secretDigest, idemDigest), floorBoundEnrollmentCommitmentVerifier{
		authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch,
	})
	if err != nil || completed.CredentialState != endpoint.CredentialIssued || completed.SessionToken == "" {
		t.Fatalf("Complete = %+v err=%v", completed, err)
	}
	assertActiveCompletionHierarchy(f.ctx, t, f.fixture.harness, completed.Receipt.SessionID)
	var memberCount int
	if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM device_group_memberships WHERE group_id=$1 AND endpoint_id=$2`, f.fixture.groupID, completed.Receipt.DeviceID).Scan(&memberCount); err != nil || memberCount != 1 {
		t.Fatalf("target group membership count=%d err=%v, want 1", memberCount, err)
	}

	// 2. Replay on a second device is refused.
	secondKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secondPub, err := secondKey.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.prepare.InitiatePreauthorized(f.ctx, endpoint.PreauthorizedClaimInitiationInput{
		EndpointUpdateVariant: "test", ProposedName: "second-device",
		PublicKey: base64.RawURLEncoding.EncodeToString(secondPub), PreAuthorization: firstAuth.Capability,
	}); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("replay InitiatePreauthorized on second device = %v, want ErrPreauthorizedEnrollmentForbidden", err)
	}

	// 3. Human revocation refuses consumption of an agent-minted token.
	humanRevokedAuth, _ := f.mintOne(f.credential.Secret)
	if _, err := f.owner.Revoke(f.ctx, f.fixture.session, humanRevokedAuth.ID); err != nil {
		t.Fatalf("human Revoke: %v", err)
	}
	requireNoAgentTokenUse(t, f, humanRevokedAuth, "human revocation")

	// 4. Expiry refuses consumption of an agent-minted token.
	expiredAuth, _ := f.mintOne(f.credential.Secret)
	if _, err := f.fixture.harness.MigrationPool().Exec(f.ctx, `UPDATE preauthorized_enrollment_authorizations SET expires_at=created_at+interval '1 microsecond' WHERE id=$1`, expiredAuth.ID); err != nil {
		t.Fatal(err)
	}
	requireNoAgentTokenUse(t, f, expiredAuth, "expiry")

	// 5. Mint an unconsumed token at each pre-consumption stage, then revoke the credential.
	beforeInitiateAuth, _ := f.mintOne(f.credential.Secret)
	beforeProofAuth, _ := f.mintOne(f.credential.Secret)
	beforeProofCoord := lifecycleCoordinate(t, beforeProofAuth)
	beforeProofClaim := initiateLifecycleClaim(t, f.prepare, beforeProofCoord)

	if err := f.tokens.Revoke(f.ctx, f.fixture.session, f.credential.Token.ID); err != nil {
		t.Fatalf("revoke agent credential: %v", err)
	}

	// 5a. Already-consumed enrolment stays active and same-receipt recovery is unchanged.
	assertActiveCompletionHierarchy(f.ctx, t, f.fixture.harness, completed.Receipt.SessionID)
	recovered, err := completionSvc.Complete(f.ctx, completionRequest(claimID, secretDigest, idemDigest), floorBoundEnrollmentCommitmentVerifier{
		authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch,
	})
	if err != nil || recovered.CredentialState != endpoint.CredentialNotReissued || recovered.Receipt.DeviceID != completed.Receipt.DeviceID {
		t.Fatalf("same-receipt recovery after credential revocation = %+v err=%v", recovered, err)
	}

	// 5b. A token no device has presented is refused at initiation and spends no use.
	requireNoAgentTokenUse(t, f, beforeInitiateAuth, "credential revocation")

	// 5c. Reserved-but-unverified claim is refused and terminalised at VerifyPendingClaimProofTransition.
	bpSecret, err := base64.RawURLEncoding.DecodeString(beforeProofClaim.Message["claimSecret"].(string))
	if err != nil {
		t.Fatal(err)
	}
	bpDigest := sha256.Sum256(bpSecret)
	var proofRefused bool
	if err := store.WithTx(f.ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var txErr error
		proofRefused, txErr = endpoint.VerifyPendingClaimProofTransition(f.ctx, tx, endpoint.ClaimProofRequest{
			ClaimID: beforeProofClaim.Message["claimId"].(string), SecretDigest: bpDigest[:], UnsignedBody: []byte(`{"proof":"revoked-credential"}`),
		}, acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)})
		return txErr
	}); err != nil || !proofRefused {
		t.Fatalf("VerifyPendingClaimProofTransition after credential revocation: refused=%t err=%v, want refused=true nil", proofRefused, err)
	}
	var useState string
	var approvalCount int
	if err := pool.QueryRow(f.ctx, `
		SELECT u.state,
		       (SELECT count(*) FROM device_enrollment_approvals WHERE claim_id=u.claim_id)
		FROM preauthorized_enrollment_authorization_uses u
		WHERE u.authorization_id=$1`, beforeProofAuth.ID).Scan(&useState, &approvalCount); err != nil {
		t.Fatal(err)
	}
	if useState != "revoked" || approvalCount != 0 {
		t.Fatalf("post-proof-refusal state=%s approvals=%d, want revoked/0", useState, approvalCount)
	}
}

// requireNoAgentTokenUse presents the token from a new device and requires the
// refusal, with no use reserved.
func requireNoAgentTokenUse(t *testing.T, f *agentPreauthConsumerFixture, authorization endpoint.PreauthorizedEnrollmentAuthorization, after string) {
	t.Helper()
	if _, err := f.prepare.InitiatePreauthorized(f.ctx, newReusableDevice(t, "refused-agent-mac", authorization.Capability).input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("InitiatePreauthorized after %s = %v, want ErrPreauthorizedEnrollmentForbidden", after, err)
	}
	var uses int
	if err := f.fixture.harness.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM preauthorized_enrollment_authorization_uses WHERE authorization_id=$1`, authorization.ID).Scan(&uses); err != nil || uses != 0 {
		t.Fatalf("InitiatePreauthorized after %s reserved %d uses (err=%v)", after, uses, err)
	}
}

// TestAgentPreauthorizedInactiveOrDemotedIssuerRefusedAtMintAndConsumption
// proves AC2 for both disabling and demoting the issuing Owner.
func TestAgentPreauthorizedInactiveOrDemotedIssuerRefusedAtMintAndConsumption(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		sql  string
	}{
		{name: "disabled issuer", sql: `UPDATE users SET state='disabled' WHERE id=$1`},
		{name: "demoted issuer", sql: `UPDATE access_assignments SET role='operator' WHERE user_id=$1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAgentPreauthConsumerFixture(t)
			unconsumedAuth, _ := f.mintOne(f.credential.Secret)
			// Pre-admit a use before the Owner loses authority so we also verify the service's own in-tx mint check.
			admitted, err := f.tokens.AdmitGrantedAgent(f.ctx, f.credential.Secret, "POST /api/v1/device-enrollment/preauthorizations", apitoken.AgentEnrolmentPreauthorizations)
			if err != nil {
				t.Fatalf("AdmitGrantedAgent before loss: %v", err)
			}
			if _, err := f.fixture.harness.MigrationPool().Exec(f.ctx, tc.sql, f.fixture.session.UserID); err != nil {
				t.Fatal(err)
			}
			// Route admission refuses further mints.
			if _, err := f.tokens.AdmitGrantedAgent(f.ctx, f.credential.Secret, "POST /api/v1/device-enrollment/preauthorizations", apitoken.AgentEnrolmentPreauthorizations); !errors.Is(err, apitoken.ErrForbidden) {
				t.Errorf("AdmitGrantedAgent after %s = %v, want ErrForbidden", tc.name, err)
			}
			// Service Mint itself also refuses an already-admitted use.
			staleSession := auth.Session{
				UserID: admitted.MintedByUserID,
				AgentGrant: &auth.AgentGrant{
					TokenID: uuid.MustParse(admitted.TokenID), UseID: admitted.UseID, Capability: authz.ApproveDeviceEnrollment,
				},
			}
			if _, err := f.owner.Mint(f.ctx, staleSession, endpoint.PreauthorizedEnrollmentMintRequest{
				Count: 1, EndpointUpdateVariant: "test", TargetGroupID: f.fixture.groupID.String(),
				ExpiresAt: time.Now().UTC().Add(30 * time.Minute), MaximumUses: 1,
			}); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
				t.Errorf("Mint after %s = %v, want ErrPreauthorizedEnrollmentForbidden", tc.name, err)
			}
			// Consumption of the already-minted unconsumed token is refused.
			requireNoAgentTokenUse(t, f, unconsumedAuth, tc.name)
		})
	}
}

// A credential's grant covers macOS tokens, so it cannot mint one for Linux.
func TestAgentPreauthorizedMintRefusesLinux(t *testing.T) {
	f := newAgentPreauthConsumerFixture(t)
	admitted, err := f.tokens.AdmitGrantedAgent(f.ctx, f.credential.Secret, "POST /api/v1/device-enrollment/preauthorizations", apitoken.AgentEnrolmentPreauthorizations)
	if err != nil {
		t.Fatal(err)
	}
	session := auth.Session{
		UserID:     admitted.MintedByUserID,
		AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(admitted.TokenID), UseID: admitted.UseID, Capability: authz.ApproveDeviceEnrollment},
	}
	request := endpoint.PreauthorizedEnrollmentMintRequest{
		Count: 1, EndpointUpdateVariant: "test", TargetGroupID: f.fixture.groupID.String(),
		ExpiresAt: time.Now().UTC().Add(30 * time.Minute), MaximumUses: 1, Platform: "linux",
	}
	if _, err := f.owner.Mint(f.ctx, session, request); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("Linux mint = %v, want forbidden", err)
	}
	// The platform was the only reason.
	request.Platform = "macos"
	minted, err := f.owner.Mint(f.ctx, session, request)
	if err != nil || len(minted.Authorizations) != 1 || minted.Authorizations[0].Platform != "macos" {
		t.Fatalf("macOS mint = %#v, %v", minted, err)
	}
}
