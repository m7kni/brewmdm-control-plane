package endpoint_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// userSignInFixture is a person with no console role who signed in on the
// enrolment page, and the prepared pre-authorisation environment.
type userSignInFixture struct {
	*preauthorizedEnrollmentFixture
	owner                  *endpoint.PreauthorizedEnrollmentService
	prepare                *endpoint.PreauthorizedEnrollmentPrepareService
	instanceID             uuid.UUID
	user, identity, signIn uuid.UUID
}

func newUserSignInFixture(t *testing.T) userSignInFixture {
	t.Helper()
	base, owner, prepare, _ := newPreparedLifecycleEnvironment(t, 1)
	fixture := userSignInFixture{preauthorizedEnrollmentFixture: base, owner: owner, prepare: prepare, user: uuid.New(), identity: uuid.New(), signIn: uuid.New()}
	if err := base.harness.ApplicationPool().QueryRow(t.Context(), `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&fixture.instanceID); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{"INSERT INTO users(id,role,state) VALUES ($1,NULL,'active')", []any{fixture.user}},
		// The pre-authorising Owner is signed in, so the one active connection exists.
		{"INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) SELECT $1,id,issuer,'person-subject',$2 FROM oidc_connections WHERE state='active'", []any{fixture.identity, fixture.user}},
		{"INSERT INTO user_enrolment_sign_ins(id,user_id,oidc_identity_id,authority_digest,token_digest,created_at,expires_at) VALUES ($1,$2,$3,sha256('fixture-authority'),sha256('t'),clock_timestamp(),clock_timestamp()+interval '30 minutes')", []any{fixture.signIn, fixture.user, fixture.identity}},
	} {
		if _, err := fixture.harness.MigrationPool().Exec(t.Context(), statement.query, statement.args...); err != nil {
			t.Fatalf("%v: %s", err, statement.query)
		}
	}
	return fixture
}

func (fixture userSignInFixture) mint(t *testing.T) (endpoint.UserSignInAuthorization, error) {
	t.Helper()
	var minted endpoint.UserSignInAuthorization
	err := store.WithTx(t.Context(), fixture.harness.MigrationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(t.Context(), tx)
		if err != nil {
			return err
		}
		minted, err = fixture.owner.MintForUserSignInTx(t.Context(), tx, endpoint.UserSignInMint{SignInID: fixture.signIn, UserID: fixture.user, EndpointUpdateVariant: "test", Now: now, ExpiresAt: now.Add(time.Hour)})
		return err
	})
	return minted, err
}

func (fixture userSignInFixture) claim(t *testing.T) endpoint.PreauthorizedClaimInitiationResult {
	t.Helper()
	minted, err := fixture.mint(t)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	coordinate := lifecycleCoordinate(t, endpoint.PreauthorizedEnrollmentAuthorization{ID: minted.ID.String(), Capability: minted.Capability})
	return initiateLifecycleClaim(t, fixture.prepare, coordinate)
}

func (fixture userSignInFixture) deactivate(t *testing.T) {
	t.Helper()
	if _, err := fixture.harness.AdminPool().Exec(t.Context(), "UPDATE users SET state='disabled' WHERE id=$1", fixture.user); err != nil {
		t.Fatal(err)
	}
}

func (fixture userSignInFixture) count(t *testing.T, query string, args ...any) (n int) {
	t.Helper()
	if err := fixture.harness.AdminPool().QueryRow(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatalf("%v: %s", err, query)
	}
	return n
}

const inactiveApprovalRefusals = "SELECT count(*) FROM audit_events WHERE event_type='user-enrolment.refused' AND actor_user_id=$1 AND data->>'stage'='agent-approval' AND data->>'reason'='user-inactive'"

func (fixture userSignInFixture) complete(t *testing.T, claim endpoint.PreauthorizedClaimInitiationResult, secretDigest []byte, between func()) (endpoint.ClaimCompletionResult, error) {
	t.Helper()
	ctx := context.Background()
	policy := testEnrollmentPolicyRecorder()
	claimID := claim.Message["claimId"].(string)
	challenge, err := endpoint.NewClaimConsumptionChallengeService(fixture.harness.ApplicationPool(), policy, nil).Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{ClaimID: claimID, SecretDigest: secretDigest, UnsignedBody: platformPrefixProposalBody()})
	if err != nil {
		t.Fatalf("issue completion challenge: %v", err)
	}
	if between != nil {
		between()
	}
	return endpoint.NewClaimCompletionService(fixture.harness.MigrationPool(), audit.NewPostgresAppender(), policy).Complete(ctx, completionRequest(claimID, secretDigest, fixedDigest(0x47)), floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch})
}

// A sign-in's agent claim is approved without an administrator, joins no group
// and makes the person who signed in the device's verified custodian (#1574
// AC2), even where no directory has provisioned them.
func TestUserSignInAgentClaimIsApprovedForThePersonAsCustodian(t *testing.T) {
	t.Parallel()
	fixture := newUserSignInFixture(t)
	claim := fixture.claim(t)
	secretDigest := consumeLifecycleClaimProofWithPool(t, fixture.harness.MigrationPool(), claim)
	completed, err := fixture.complete(t, claim, secretDigest, nil)
	if err != nil || completed.CredentialState != endpoint.CredentialIssued {
		t.Fatalf("complete = %#v, %v", completed, err)
	}
	device := completed.Receipt.DeviceID
	if n := fixture.count(t, "SELECT count(*) FROM device_directory_assignments WHERE device_id=$1 AND kind='user' AND source='enrolment' AND verified AND enrolment_id=$2 AND provider='https://issuer.testdb.invalid' AND subject_id='person-subject' AND ended_at IS NULL", device, fixture.signIn); n != 1 {
		t.Errorf("verified custodian assignments = %d, want 1", n)
	}
	if n := fixture.count(t, "SELECT count(*) FROM audit_events WHERE event_type='device.directory-assignment.set' AND actor_user_id=$1 AND subject_id=$2", fixture.user, device); n != 1 {
		t.Errorf("custodian audits = %d, want 1", n)
	}
	if n := fixture.count(t, "SELECT count(*) FROM device_group_memberships WHERE endpoint_id=$1", device); n != 0 {
		t.Errorf("group memberships = %d, want none", n)
	}
	if n := fixture.count(t, "SELECT count(*) FROM managed_endpoints WHERE id=$1 AND enrollment_approval_source='preauthorized' AND enrollment_approving_owner_user_id IS NULL", device); n != 1 {
		t.Error("the endpoint's approval is not attributed to the authorisation")
	}
	if n := fixture.count(t, "SELECT count(*) FROM preauthorized_enrollment_authorization_uses WHERE endpoint_id=$1 AND target_group_id IS NULL AND target_group_revision IS NULL", device); n != 1 {
		t.Error("the use does not record the endpoint")
	}

	ctx := t.Context()
	var assignmentID uuid.UUID
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT id FROM device_directory_assignments WHERE device_id=$1 AND ended_at IS NULL`, device).Scan(&assignmentID); err != nil {
		t.Fatal(err)
	}
	completion := endpoint.NewClaimCompletionService(fixture.harness.MigrationPool(), audit.NewPostgresAppender(), testEnrollmentPolicyRecorder())
	replayed, err := completion.Complete(ctx, completionRequest(claim.Message["claimId"].(string), secretDigest, fixedDigest(0x47)), unexpectedVerifier{t: t})
	if err != nil || replayed.CredentialState != endpoint.CredentialNotReissued || replayed.Receipt.DeviceID != device {
		t.Fatalf("replay: state %q, same device %t, error %v", replayed.CredentialState, replayed.Receipt.DeviceID == device, err)
	}
	if n := fixture.count(t, `SELECT count(*) FROM device_directory_assignments WHERE device_id=$1 OR enrolment_id=$2`, device, fixture.signIn); n != 1 {
		t.Errorf("assignments after completion replay = %d, want 1", n)
	}
	if n := fixture.count(t, `SELECT count(*) FROM device_directory_assignments WHERE id=$1 AND device_id=$2 AND enrolment_id=$3 AND verified AND ended_at IS NULL`, assignmentID, device, fixture.signIn); n != 1 {
		t.Error("completion replay changed the enrolling person's verified assignment")
	}
}

// A person deactivated before their agent proves its key is not approved, and
// the refusal is audited with the claim's terminal state.
func TestUserSignInAgentClaimIsRefusedForAnInactivePersonAtProof(t *testing.T) {
	t.Parallel()
	fixture := newUserSignInFixture(t)
	claim := fixture.claim(t)
	fixture.deactivate(t)
	secret, err := base64.RawURLEncoding.DecodeString(claim.Message["claimSecret"].(string))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(secret)
	refused := false
	if err := store.WithTx(t.Context(), fixture.harness.MigrationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		refused, err = endpoint.VerifyPendingClaimProofTransition(t.Context(), tx, endpoint.ClaimProofRequest{ClaimID: claim.Message["claimId"].(string), SecretDigest: digest[:], UnsignedBody: []byte(`{"proof":"inactive"}`)}, acceptingVerifier{got: make(chan endpoint.ProofExpectation, 1)})
		return err
	}); err != nil || !refused {
		t.Fatalf("proof of an inactive person's claim = refused %v, %v", refused, err)
	}
	if n := fixture.count(t, "SELECT count(*) FROM device_enrollment_approvals"); n != 0 {
		t.Errorf("approvals = %d, want none", n)
	}
	if n := fixture.count(t, inactiveApprovalRefusals, fixture.user); n != 1 {
		t.Errorf("refusal audits = %d, want 1", n)
	}
	if n := fixture.count(t, "SELECT count(*) FROM preauthorized_enrollment_authorizations AS authz JOIN preauthorized_enrollment_authorization_uses AS claim_use ON claim_use.authorization_id=authz.id WHERE authz.user_sign_in_id=$1 AND authz.use_count=0 AND claim_use.state='expired'", fixture.signIn); n != 1 {
		t.Error("the refused proof did not end its use without spending the token")
	}
}

// Deactivation between approval and completion creates no endpoint.
func TestUserSignInAgentClaimIsRefusedForAnInactivePersonAtCompletion(t *testing.T) {
	t.Parallel()
	fixture := newUserSignInFixture(t)
	claim := fixture.claim(t)
	_, err := fixture.complete(t, claim, consumeLifecycleClaimProofWithPool(t, fixture.harness.MigrationPool(), claim), func() { fixture.deactivate(t) })
	if !errors.Is(err, endpoint.ErrPreauthorizedPlacementUnavailable) {
		t.Fatalf("complete for an inactive person = %v", err)
	}
	if n := fixture.count(t, "SELECT count(*) FROM managed_endpoints"); n != 0 {
		t.Errorf("endpoints = %d, want none", n)
	}
	if n := fixture.count(t, inactiveApprovalRefusals, fixture.user); n != 1 {
		t.Errorf("refusal audits = %d, want 1", n)
	}
}

func TestGroupedPreauthorizationRejectsPortalCursor(t *testing.T) {
	t.Parallel()
	fixture := newUserSignInFixture(t)
	portal, err := fixture.mint(t)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.owner.Mint(t.Context(), fixture.session, preauthorizedMintRequest(fixture.groupID, 1)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []uuid.UUID{uuid.New(), portal.ID} {
		if _, err := fixture.owner.List(t.Context(), fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: 1, AfterAuthorizationID: id.String()}); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentInvalid) {
			t.Errorf("non-grouped cursor returned %v, want invalid", err)
		}
	}
	full, err := fixture.owner.List(t.Context(), fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: 2})
	if err != nil || full.Total != 2 || len(full.Items) != 2 {
		t.Fatalf("grouped list total=%d size=%d err=%v", full.Total, len(full.Items), err)
	}
	for _, item := range full.Items {
		if item.ID == portal.ID.String() || item.TargetGroupID != fixture.groupID.String() {
			t.Fatal("grouped list contains a record from outside its domain")
		}
	}
	first, err := fixture.owner.List(t.Context(), fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: 1})
	if err != nil || len(first.Items) != 1 || first.Items[0].ID != full.Items[0].ID || first.NextAuthorizationID != full.Items[0].ID || first.Total != 2 {
		t.Fatalf("first grouped page does not match the full result: %v", err)
	}
	next, err := fixture.owner.List(t.Context(), fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: 1, AfterAuthorizationID: first.NextAuthorizationID})
	if err != nil || len(next.Items) != 1 || next.Items[0].ID != full.Items[1].ID || next.NextAuthorizationID != "" || next.Total != 2 {
		t.Fatalf("continuation did not return the second grouped record: %v", err)
	}
}

func TestGroupedPreauthorizationRejectsPortalRevoke(t *testing.T) {
	t.Parallel()
	fixture := newUserSignInFixture(t)
	portal, err := fixture.mint(t)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []uuid.UUID{uuid.New(), portal.ID} {
		if _, err := fixture.owner.Revoke(t.Context(), fixture.session, id.String()); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentNotFound) {
			t.Errorf("non-grouped revoke returned %v, want not found", err)
		}
	}
	if n := fixture.count(t, `SELECT count(*) FROM preauthorized_enrollment_authorizations WHERE id=$1 AND state='active' AND generation=1 AND revoked_at IS NULL AND revoked_by_user_id IS NULL AND use_count=0`, portal.ID); n != 1 {
		t.Error("grouped revoke changed the portal authorisation")
	}
	const success = `SELECT count(*) FROM audit_events WHERE event_type='device.enrollment.preauthorization.revoked' AND subject_id=$1`
	if fixture.count(t, success, portal.ID) != 0 {
		t.Error("grouped revoke audited success on a portal authorisation")
	}
	listed, err := fixture.owner.List(t.Context(), fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: 1})
	if err != nil || len(listed.Items) != 1 {
		t.Fatalf("grouped list for positive revoke: %v", err)
	}
	grouped := listed.Items[0].ID
	if _, err := fixture.owner.Revoke(t.Context(), fixture.session, grouped); err != nil {
		t.Fatalf("ordinary grouped revoke: %v", err)
	}
	if n := fixture.count(t, `SELECT count(*) FROM preauthorized_enrollment_authorizations WHERE id=$1 AND state='revoked' AND generation=2`, grouped); n != 1 || fixture.count(t, success, grouped) != 1 {
		t.Error("ordinary grouped revoke did not record the expected effect")
	}
}

// Dormant sign-ins mint once without extending the Owner's grouped list.
func TestUserSignInMintsOnceOutsideTheOwnerList(t *testing.T) {
	t.Parallel()
	fixture := newUserSignInFixture(t)
	minted, err := fixture.mint(t)
	if err != nil || len(minted.Capability) != 43 || minted.InstanceID != fixture.instanceID {
		t.Fatalf("mint = %+v, %v", minted.ID, err)
	}
	if _, err := fixture.mint(t); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentConflict) {
		t.Fatalf("second mint = %v, want conflict", err)
	}
	listed, err := fixture.owner.List(t.Context(), fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: 10})
	if err != nil || listed.Total != 1 || len(listed.Items) != 1 {
		t.Fatalf("list = %+v, %v", listed, err)
	}
	if item := listed.Items[0]; item.ID == minted.ID.String() || item.TargetGroupID == "" || item.TargetGroupName == "" {
		t.Errorf("Owner list no longer contains only grouped authorisations: %+v", item)
	}
	if n := fixture.count(t, "SELECT count(*) FROM audit_events WHERE event_type='device.enrollment.preauthorization.minted' AND actor_user_id=$1 AND subject_id=$2", fixture.user, minted.ID); n != 1 {
		t.Errorf("mint audits = %d, want 1", n)
	}
}
