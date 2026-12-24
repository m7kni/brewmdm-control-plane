package endpoint_test

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

// enrolOnClaimRoute takes one device through the claim route an agent given
// an enrolment token uses: reservation, preapproval proof, completion
// challenge and completion. It returns the enrolled device ID.
func enrolOnClaimRoute(ctx context.Context, t *testing.T, fixture *preauthorizedEnrollmentFixture, service *endpoint.PreauthorizedEnrollmentPrepareService, candidate *reusableDevice, idempotency byte) string {
	t.Helper()
	if candidate.created.Message == nil {
		created, err := service.InitiatePreauthorized(ctx, candidate.input)
		if err != nil || !created.Created {
			t.Fatalf("initiate %s = %#v, %v", candidate.input.ProposedName, created, err)
		}
		candidate.created = created
	}
	if candidate.prove(ctx, t, fixture) {
		t.Fatalf("valid proof for %s was refused", candidate.input.ProposedName)
	}
	return completeOnClaimRoute(ctx, t, fixture, candidate, idempotency)
}

// completeOnClaimRoute finishes an enrolment whose proof was accepted.
func completeOnClaimRoute(ctx context.Context, t *testing.T, fixture *preauthorizedEnrollmentFixture, candidate *reusableDevice, idempotency byte) string {
	t.Helper()
	policy := testEnrollmentPolicyRecorder()
	challenge, err := endpoint.NewClaimConsumptionChallengeService(fixture.harness.ApplicationPool(), policy, nil).Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{
		ClaimID: candidate.claimID(), SecretDigest: candidate.secretDigest(t), UnsignedBody: platformPrefixProposalBody(),
	})
	if err != nil {
		t.Fatalf("completion challenge for %s: %v", candidate.input.ProposedName, err)
	}
	completed, err := endpoint.NewClaimCompletionService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), policy).Complete(ctx,
		completionRequest(candidate.claimID(), candidate.secretDigest(t), fixedDigest(idempotency)),
		floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch})
	if err != nil || completed.CredentialState != endpoint.CredentialIssued {
		t.Fatalf("complete %s: state=%s, err=%v", candidate.input.ProposedName, completed.CredentialState, err)
	}
	return completed.Receipt.DeviceID
}

// TestOneDeviceEnrollmentTokenEnrolsOneMacWithoutAResponseSigner proves #4331
// AC1: a token for one device is redeemed on the claim route, the same as a
// reusable token with a limit of one, on a server that holds no
// pre-authorised response-signing key. A second Mac is refused whether it
// reserved before or after the first Mac's proof spent the token.
func TestOneDeviceEnrollmentTokenEnrolsOneMacWithoutAResponseSigner(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	pool := fixture.harness.ApplicationPool()
	var signers int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM preauthorized_enrollment_response_signing_keys`).Scan(&signers); err != nil || signers != 0 {
		t.Fatalf("fixture response signers = %d, %v; want none", signers, err)
	}
	token := mintReusable(ctx, t, fixture, 1, 1, time.Hour)[0]
	service := newReusablePrepareService(t, fixture)

	first := newReusableDevice(t, "one-device-mac-1", token.Capability)
	second := newReusableDevice(t, "one-device-mac-2", token.Capability)
	var err error
	if first.created, err = service.InitiatePreauthorized(ctx, first.input); err != nil || !first.created.Created {
		t.Fatalf("initiate first Mac = %#v, %v", first.created, err)
	}
	// A reservation spends nothing, so a second Mac may reserve too. Only one
	// proof can spend the single use.
	if second.created, err = service.InitiatePreauthorized(ctx, second.input); err != nil || !second.created.Created {
		t.Fatalf("initiate second Mac = %#v, %v", second.created, err)
	}
	deviceID := enrolOnClaimRoute(ctx, t, fixture, service, &first, 0x41)
	if !second.prove(ctx, t, fixture) {
		t.Fatal("second Mac's proof on a spent one-device token was not refused")
	}
	third := newReusableDevice(t, "one-device-mac-3", token.Capability)
	if _, err := service.InitiatePreauthorized(ctx, third.input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("third Mac on a spent one-device token: %v", err)
	}
	if _, err := service.InitiatePreauthorized(ctx, first.input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("enrolled Mac re-initiated: %v", err)
	}

	var state string
	var useCount, consumedUses, exhaustedUses, members, outcomes int
	var reserved, consumed, bound bool
	if err := pool.QueryRow(ctx, `SELECT a.state,a.use_count,a.reserved_at IS NOT NULL,a.consumed_at IS NOT NULL,a.bound_device_key_fingerprint IS NOT NULL,
		(SELECT count(*) FROM preauthorized_enrollment_authorization_uses WHERE authorization_id=a.id AND state='consumed' AND endpoint_id IS NOT NULL),
		(SELECT count(*) FROM preauthorized_enrollment_authorization_uses WHERE authorization_id=a.id AND state='exhausted'),
		(SELECT count(*) FROM device_group_memberships AS m JOIN device_groups AS g ON g.id=m.group_id AND m.revision=g.current_revision
		  WHERE g.id=a.target_group_id AND m.endpoint_id::text=$2),
		(SELECT count(*) FROM preauthorized_enrollment_prepare_outcomes WHERE authorization_id=a.id)
		FROM preauthorized_enrollment_authorizations AS a WHERE a.id=$1`, token.ID, deviceID).Scan(
		&state, &useCount, &reserved, &consumed, &bound, &consumedUses, &exhaustedUses, &members, &outcomes); err != nil {
		t.Fatal(err)
	}
	if state != "consumed" || useCount != 1 || !reserved || !consumed || bound || consumedUses != 1 || exhaustedUses != 1 || members != 1 || outcomes != 0 {
		t.Fatalf("spent one-device token: state=%s uses=%d reserved=%t consumed=%t bound=%t consumedUses=%d exhaustedUses=%d members=%d outcomes=%d",
			state, useCount, reserved, consumed, bound, consumedUses, exhaustedUses, members, outcomes)
	}
	if audits := reusableRefusalAudits(ctx, t, fixture, token.ID); audits["exhausted"] != 2 || len(audits) != 1 {
		t.Fatalf("spent one-device token refusal audits = %v", audits)
	}
}

// TestAgentIssuedOneDeviceTokenOnTheClaimRouteFollowsItsIssuer keeps the agent
// credential rules for a one-device token an agent credential minted: it
// enrols one Mac through the claim route, and once the credential is revoked
// neither a new reservation nor a pending proof can use the token.
func TestAgentIssuedOneDeviceTokenOnTheClaimRouteFollowsItsIssuer(t *testing.T) {
	t.Parallel()
	f := newAgentPreauthConsumerFixture(t)
	ctx := f.ctx
	enrolled, _ := f.mintOne(f.credential.Secret)
	pendingToken, _ := f.mintOne(f.credential.Secret)
	unusedToken, _ := f.mintOne(f.credential.Secret)

	mac := newReusableDevice(t, "agent-token-mac", enrolled.Capability)
	enrolOnClaimRoute(ctx, t, f.fixture, f.prepare, &mac, 0x51)
	if _, err := f.prepare.InitiatePreauthorized(ctx, newReusableDevice(t, "agent-token-second-mac", enrolled.Capability).input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("second Mac on a spent agent-issued token: %v", err)
	}

	pending := newReusableDevice(t, "agent-token-pending-mac", pendingToken.Capability)
	var err error
	if pending.created, err = f.prepare.InitiatePreauthorized(ctx, pending.input); err != nil || !pending.created.Created {
		t.Fatalf("reserve before credential revocation = %#v, %v", pending.created, err)
	}
	if err := f.tokens.Revoke(ctx, f.fixture.session, f.credential.Token.ID); err != nil {
		t.Fatalf("revoke agent credential: %v", err)
	}
	if !pending.prove(ctx, t, f.fixture) {
		t.Fatal("proof after the issuing credential was revoked was not refused")
	}
	if _, err := f.prepare.InitiatePreauthorized(ctx, newReusableDevice(t, "agent-token-late-mac", unusedToken.Capability).input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("reservation after the issuing credential was revoked: %v", err)
	}
	var pendingState string
	var pendingUses int
	if err := f.fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT a.state,a.use_count FROM preauthorized_enrollment_authorizations AS a WHERE a.id=$1`, pendingToken.ID).Scan(&pendingState, &pendingUses); err != nil {
		t.Fatal(err)
	}
	if pendingState == "consumed" || pendingUses != 0 {
		t.Fatalf("refused agent-issued token spent a use: state=%s uses=%d", pendingState, pendingUses)
	}
}

// TestRepairSuccessorOnTheClaimRouteAdmitsOnlyItsLinkedKey: a repair names the
// device key its successor is for. The repair route is retired, but the claim
// route still holds an unspent successor to that key, so another Mac cannot
// spend it.
func TestRepairSuccessorOnTheClaimRouteAdmitsOnlyItsLinkedKey(t *testing.T) {
	t.Parallel()
	fixture, _, service, authorizations := newPreparedLifecycleEnvironment(t, 2)
	ctx := context.Background()
	old := lifecycleCoordinate(t, authorizations[0])
	claim := initiateLifecycleClaim(t, service, old)
	_ = consumeLifecycleClaimProof(t, fixture, claim)
	if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE device_enrollment_claims SET expires_at=created_at+interval '1 microsecond' WHERE id=$1`, claim.Message["claimId"].(string)); err != nil {
		t.Fatal(err)
	}
	successor := authorizations[1]
	recordSignedRepair(t, fixture, old, successor.ID, "")

	if _, err := service.InitiatePreauthorized(ctx, newReusableDevice(t, "other-mac", successor.Capability).input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("another Mac on a repair successor: %v, want forbidden", err)
	}
	var uses int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM preauthorized_enrollment_authorization_uses WHERE authorization_id=$1`, successor.ID).Scan(&uses); err != nil || uses != 0 {
		t.Fatalf("refused Mac left %d uses on the successor, err=%v", uses, err)
	}

	linked := reusableDevice{input: endpoint.PreauthorizedClaimInitiationInput{
		EndpointUpdateVariant: "test", ProposedName: "repaired-mac",
		PublicKey: base64.RawURLEncoding.EncodeToString(old.publicKey), PreAuthorization: successor.Capability,
	}}
	var err error
	if linked.created, err = service.InitiatePreauthorized(ctx, linked.input); err != nil || !linked.created.Created {
		t.Fatalf("linked Mac on its repair successor = %#v, %v", linked.created, err)
	}
	if linked.prove(ctx, t, fixture) {
		t.Fatal("linked Mac's proof was refused")
	}
}

// TestUserSignInTokenEnrolsOneMacOnTheClaimRoute proves #4331 AC2 for the
// token the enrolment page puts in its agent setup file: one Mac redeems it on
// the claim route with no signed prepare, and a second Mac is refused.
func TestUserSignInTokenEnrolsOneMacOnTheClaimRoute(t *testing.T) {
	t.Parallel()
	fixture := newUserSignInFixture(t)
	ctx := t.Context()
	minted, err := fixture.mint(t)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	first := newReusableDevice(t, "portal-mac-1", minted.Capability)
	second := newReusableDevice(t, "portal-mac-2", minted.Capability)
	if first.created, err = fixture.prepare.InitiatePreauthorized(ctx, first.input); err != nil || !first.created.Created {
		t.Fatalf("initiate a sign-in token on the claim route: %v", err)
	}
	if second.created, err = fixture.prepare.InitiatePreauthorized(ctx, second.input); err != nil || !second.created.Created {
		t.Fatalf("initiate second Mac: %v", err)
	}
	device := enrolOnClaimRoute(ctx, t, fixture.preauthorizedEnrollmentFixture, fixture.prepare, &first, 0x71)
	if !second.prove(ctx, t, fixture.preauthorizedEnrollmentFixture) {
		t.Error("second Mac's proof on a spent sign-in token was not refused")
	}
	if _, err := fixture.prepare.InitiatePreauthorized(ctx, newReusableDevice(t, "portal-mac-3", minted.Capability).input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Errorf("third Mac on a spent sign-in token: %v", err)
	}
	if n := fixture.count(t, "SELECT count(*) FROM preauthorized_enrollment_authorizations WHERE id=$1 AND state='consumed' AND use_count=1 AND bound_device_key_fingerprint IS NULL", minted.ID); n != 1 {
		t.Error("the sign-in token is not spent exactly once")
	}
	if n := fixture.count(t, "SELECT count(*) FROM preauthorized_enrollment_prepare_outcomes WHERE authorization_id=$1", minted.ID); n != 0 {
		t.Errorf("signed prepare outcomes = %d, want none", n)
	}
	if n := fixture.count(t, "SELECT count(*) FROM device_directory_assignments WHERE device_id=$1 AND source='enrolment' AND verified AND enrolment_id=$2 AND subject_id='person-subject' AND ended_at IS NULL", device, fixture.signIn); n != 1 {
		t.Errorf("verified custodian assignments = %d, want 1", n)
	}
	if n := fixture.count(t, "SELECT count(*) FROM device_group_memberships WHERE endpoint_id=$1", device); n != 0 {
		t.Errorf("group memberships = %d, want none", n)
	}
}

// TestUserSignInTokenOnTheClaimRouteNeedsAnActivePerson keeps the sign-in
// rule on the claim route: a person deactivated before the proof, or between
// the proof and completion, enrols no Mac, and the refusal is audited.
func TestUserSignInTokenOnTheClaimRouteNeedsAnActivePerson(t *testing.T) {
	t.Parallel()
	for _, stage := range []string{"proof", "completion"} {
		t.Run(stage, func(t *testing.T) {
			fixture := newUserSignInFixture(t)
			ctx := t.Context()
			minted, err := fixture.mint(t)
			if err != nil {
				t.Fatalf("mint: %v", err)
			}
			mac := newReusableDevice(t, "portal-mac", minted.Capability)
			if mac.created, err = fixture.prepare.InitiatePreauthorized(ctx, mac.input); err != nil || !mac.created.Created {
				t.Fatalf("initiate a sign-in token on the claim route: %v", err)
			}
			if stage == "proof" {
				fixture.deactivate(t)
				if !mac.prove(ctx, t, fixture.preauthorizedEnrollmentFixture) {
					t.Fatal("proof for an inactive person was not refused")
				}
				if n := fixture.count(t, "SELECT count(*) FROM device_enrollment_approvals"); n != 0 {
					t.Errorf("approvals = %d, want none", n)
				}
			} else {
				if mac.prove(ctx, t, fixture.preauthorizedEnrollmentFixture) {
					t.Fatal("proof for an active person was refused")
				}
				if _, err := fixture.complete(t, mac.created, mac.secretDigest(t), func() { fixture.deactivate(t) }); !errors.Is(err, endpoint.ErrPreauthorizedPlacementUnavailable) {
					t.Fatalf("complete for an inactive person = %v", err)
				}
			}
			if n := fixture.count(t, "SELECT count(*) FROM managed_endpoints"); n != 0 {
				t.Errorf("endpoints = %d, want none", n)
			}
			if n := fixture.count(t, inactiveApprovalRefusals, fixture.user); n != 1 {
				t.Errorf("refusal audits = %d, want 1", n)
			}
		})
	}
}
