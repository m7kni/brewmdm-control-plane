package enrolmentlife

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

const agentIssueRoute = "POST /api/v1/mdm/enrolment-profiles"

// agentFixture is one database with the real issuing service, the real token
// service and any number of Owners and credentials.
type agentFixture struct {
	t       *testing.T
	ctx     context.Context
	h       *testdb.Harness
	service *Service
	signer  *lifecycleSigner
	tokens  *apitoken.Service
}

type agentOwner struct {
	user    uuid.UUID
	browser IssueRequest
	session auth.Session
}

func newAgentFixture(t *testing.T) *agentFixture {
	t.Helper()
	h := lifecycleDatabase(t)
	service, signer := issuanceService(t, h)
	tokens, err := apitoken.NewServiceWithLimits(h.ApplicationPool(), apitoken.RateLimit{Requests: 10000, Window: time.Minute}, apitoken.RateLimit{Requests: 10000, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return &agentFixture{t: t, ctx: context.Background(), h: h, service: service, signer: signer, tokens: tokens.EnableReadScopes()}
}

func (f *agentFixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
		f.t.Fatalf("%v: %s", err, query)
	}
}

func (f *agentFixture) count(query string, args ...any) (n int) {
	f.t.Helper()
	if err := f.h.AdminPool().QueryRow(f.ctx, query, args...).Scan(&n); err != nil {
		f.t.Fatalf("%v: %s", err, query)
	}
	return n
}

func (f *agentFixture) owner() agentOwner {
	f.t.Helper()
	r := lifecycleOwner(f.t, f.h)
	return agentOwner{user: r.OwnerUserID, browser: r, session: auth.Session{ID: r.SessionID.String(), UserID: r.OwnerUserID.String(), Scope: authz.GeneralSession}}
}

func (f *agentFixture) mint(ctx context.Context, owner agentOwner, scopes ...apitoken.Scope) apitoken.Minted {
	f.t.Helper()
	minted, err := f.tokens.Mint(ctx, owner.session, apitoken.MintInput{Name: "enrol " + uuid.NewString()[:8], Scopes: scopes, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		f.t.Fatalf("mint %v: %v", scopes, err)
	}
	return minted
}

func (f *agentFixture) granted(owner agentOwner) apitoken.Minted {
	f.t.Helper()
	return f.mint(f.ctx, owner, apitoken.AgentOperations, apitoken.AgentEnrolmentProfiles)
}

// as is what the router gives the service for one admitted use.
func as(ctx context.Context, actor apitoken.Actor, capability authz.Capability) context.Context {
	session := auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(actor.TokenID), UseID: actor.UseID, Capability: capability}}
	return audit.WithAgentUse(auth.WithAdmittedAgent(ctx, session), actor.UseID)
}

func (f *agentFixture) admit(ctx context.Context, secret string) (context.Context, uuid.UUID) {
	f.t.Helper()
	actor, err := f.tokens.AdmitGrantedAgent(ctx, secret, agentIssueRoute, apitoken.AgentEnrolmentProfiles)
	if err != nil {
		f.t.Fatalf("admit: %v", err)
	}
	return as(ctx, actor, authz.IdentityManage), actor.UseID
}

func agentRequest(owner agentOwner, key string) IssueRequest {
	digest, fingerprint := Digests(key, nil)
	return IssueRequest{OwnerUserID: owner.user, IdempotencyDigest: digest, RequestFingerprint: fingerprint, Platform: enrol.PlatformMacOS}
}

func (f *agentFixture) issue(owner agentOwner, secret string) IssueResult {
	f.t.Helper()
	ctx, _ := f.admit(f.ctx, secret)
	result, err := f.service.Issue(ctx, agentRequest(owner, uuid.NewString()))
	if err != nil || !result.Valid() || result.Delivery != "issued" {
		f.t.Fatalf("agent issue = %s %v", result.Delivery, err)
	}
	return result
}

func issuedChallenge(t *testing.T, profile []byte) string {
	t.Helper()
	signed, err := pkcs7.Parse(profile)
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		PayloadContent []struct {
			PayloadType    string
			PayloadContent struct{ Challenge string }
		}
	}
	if err := plist.Unmarshal(signed.Content, &payload); err != nil {
		t.Fatal(err)
	}
	for _, item := range payload.PayloadContent {
		if item.PayloadType == "com.apple.security.scep" && len(item.PayloadContent.Challenge) == 43 {
			return item.PayloadContent.Challenge
		}
	}
	t.Fatal("issued profile has no challenge")
	return ""
}

// redeem is a device using the profile's challenge, as the SCEP handler does.
func (f *agentFixture) redeem(profile []byte) (checked, accepted bool) {
	f.t.Helper()
	challenge := issuedChallenge(f.t, profile)
	identities := enrol.NewPostgresIdentityStore(f.h.ApplicationPool())
	checked, err := identities.CheckChallenge(f.ctx, challenge)
	if err != nil {
		f.t.Fatal(err)
	}
	accepted, err = identities.ConsumeAndRecord(f.ctx, challenge, &x509.Certificate{Raw: []byte("synthetic device " + uuid.NewString()), NotAfter: time.Now().Add(time.Hour)})
	if err != nil {
		f.t.Fatal(err)
	}
	return checked, accepted
}

func (f *agentFixture) issuances() int {
	f.t.Helper()
	return f.count(`SELECT (SELECT count(*) FROM mdm_scep_challenges)+(SELECT count(*) FROM mdm_issued_profile_rights)+(SELECT count(*) FROM mdm_profile_issuance_receipts)+(SELECT count(*) FROM audit_events WHERE event_type='mdm.enrolment-profile.issued')+(SELECT count(*) FROM api_agent_resource_effects)`)
}

func TestAgentCredentialIssuesAnAttributedSingleUseProfile(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	owner := f.owner()
	credential := f.granted(owner)
	// The opt-in stays bound to this issuer across an Owner to Admin change.
	f.exec(`UPDATE access_assignments SET role='admin' WHERE user_id=$1`, owner.user)
	ctx, use := f.admit(f.ctx, credential.Secret)
	request := agentRequest(owner, "synthetic-agent-key-0001")
	issued, err := f.service.Issue(ctx, request)
	if err != nil || !issued.Valid() || issued.Delivery != "issued" {
		t.Fatalf("agent issue = %s %v", issued.Delivery, err)
	}
	if issued.Receipt.IssuedByOwnerUserID != owner.user || !issued.Receipt.ExpiresAt.Equal(issued.Receipt.IssuedAt.Add(15*time.Minute)) {
		t.Fatalf("receipt = %+v", issued.Receipt)
	}
	if f.count(`SELECT count(*) FROM mdm_profile_issuance_receipts WHERE id=$1 AND actor_user_id=$2 AND agent_use_id=$3`, issued.Receipt.IssuanceID, owner.user, use) != 1 {
		t.Error("the issuance does not name the credential use")
	}
	if f.count(`SELECT count(*) FROM api_agent_resource_effects WHERE use_event_id=$1 AND resource_id=$2`, use, issued.Receipt.IssuanceID) != 1 {
		t.Error("the use is not linked to the issuance")
	}
	if f.count(`SELECT count(*) FROM api_agent_domain_events link JOIN audit_events event ON event.id=link.event_id WHERE link.use_event_id=$1 AND event.event_type='mdm.enrolment-profile.issued' AND event.actor_user_id=$2 AND event.subject_id=$3`, use, owner.user, issued.Receipt.IssuanceID) != 1 {
		t.Error("the Admin's audit event is not linked to the use")
	}

	// Replay: the same credential and key never signs again.
	signatures := f.signer.calls
	again, _ := f.admit(f.ctx, credential.Secret)
	replay, err := f.service.Issue(again, request)
	if err != nil || replay.Delivery != "not-reissued" || replay.Profile != nil || !reflect.DeepEqual(replay.Receipt, issued.Receipt) || f.signer.calls != signatures {
		t.Fatalf("replay = %s %v, signatures %d to %d", replay.Delivery, err, signatures, f.signer.calls)
	}
	other := request
	other.Platform = enrol.PlatformIOS
	if _, err := f.service.Issue(again, other); !errors.Is(err, ErrConflict) {
		t.Fatalf("same key, other platform = %v, want conflict", err)
	}
	// The key belongs to this credential alone: another credential of the same
	// Admin, and the Admin's browser, each issue their own profile with it.
	second := f.granted(owner)
	secondCtx, _ := f.admit(f.ctx, second.Secret)
	foreign, err := f.service.Issue(secondCtx, request)
	if err != nil || foreign.Delivery != "issued" || foreign.Receipt.IssuanceID == issued.Receipt.IssuanceID {
		t.Fatalf("another credential with the same key = %s %v", foreign.Delivery, err)
	}
	browser := owner.browser
	browser.IdempotencyDigest, browser.RequestFingerprint = request.IdempotencyDigest, request.RequestFingerprint
	own, err := f.service.Issue(f.ctx, browser)
	if err != nil || own.Delivery != "issued" || own.Receipt.IssuanceID == issued.Receipt.IssuanceID {
		t.Fatalf("the Admin's browser with the same key = %s %v", own.Delivery, err)
	}
	if f.count(`SELECT count(*) FROM mdm_profile_issuance_receipts WHERE id=$1 AND agent_use_id IS NULL`, own.Receipt.IssuanceID) != 1 {
		t.Error("a browser issuance names a credential")
	}

	// Nothing durable beside the challenge digest came from the profile.
	for name, secret := range map[string]string{
		"profile": base64.StdEncoding.EncodeToString(issued.Profile)[:64], "challenge": issuedChallenge(t, issued.Profile), "credential": credential.Secret,
	} {
		if n := f.count(`SELECT (SELECT count(*) FROM audit_events e WHERE strpos(to_jsonb(e)::text,$1)>0)+(SELECT count(*) FROM outbox_events o WHERE strpos(to_jsonb(o)::text,$1)>0)+(SELECT count(*) FROM api_token_audit_events u WHERE strpos(to_jsonb(u)::text,$1)>0)+(SELECT count(*) FROM mdm_profile_issuance_receipts r WHERE strpos(to_jsonb(r)::text,$1)>0)`, secret); n != 0 {
			t.Errorf("%s material is stored in %d rows", name, n)
		}
	}

	// Single use.
	if checked, accepted := f.redeem(issued.Profile); !checked || !accepted {
		t.Fatalf("first use checked=%t accepted=%t", checked, accepted)
	}
	if checked, accepted := f.redeem(issued.Profile); checked || accepted {
		t.Fatalf("second use checked=%t accepted=%t", checked, accepted)
	}
	// As today, the challenge's own expiry ends an unused profile.
	f.exec(`UPDATE mdm_scep_challenges SET expires_at=clock_timestamp()-interval '1 second' WHERE digest=(SELECT challenge_sha256 FROM mdm_profile_issuance_receipts WHERE id=$1)`, foreign.Receipt.IssuanceID)
	if checked, accepted := f.redeem(foreign.Profile); checked || accepted {
		t.Fatalf("expired use checked=%t accepted=%t", checked, accepted)
	}

	// The console names the credential, and a credential sees only its own.
	list, err := f.service.ListIssued(f.ctx, owner.session)
	if err != nil || len(list) != 3 {
		t.Fatalf("list = %d %v", len(list), err)
	}
	issuers := map[uuid.UUID]string{}
	states := map[uuid.UUID]string{}
	for _, item := range list {
		states[item.IssuanceID] = item.State
		if item.Credential != nil {
			issuers[item.IssuanceID] = item.Credential.ID.String() + " " + item.Credential.Name
		}
	}
	if issuers[issued.Receipt.IssuanceID] != credential.Token.ID+" "+credential.Token.Name || issuers[foreign.Receipt.IssuanceID] != second.Token.ID+" "+second.Token.Name || issuers[own.Receipt.IssuanceID] != "" {
		t.Errorf("issuers = %v", issuers)
	}
	if states[issued.Receipt.IssuanceID] != "used" || states[foreign.Receipt.IssuanceID] != "expired" || states[own.Receipt.IssuanceID] != "unused" {
		t.Errorf("states = %v", states)
	}
	agent, _ := auth.AdmittedAgent(again)
	if list, err = f.service.ListIssued(again, agent); err != nil || len(list) != 1 || list[0].IssuanceID != issued.Receipt.IssuanceID {
		t.Errorf("the credential's own list = %+v %v", list, err)
	}
	operator := f.owner()
	f.exec(`UPDATE access_assignments SET role='operator' WHERE user_id=(SELECT id FROM users WHERE id=$1 FOR UPDATE)`, operator.user)
	if _, err := f.service.ListIssued(f.ctx, operator.session); !errors.Is(err, ErrForbidden) {
		t.Errorf("list by an operator = %v", err)
	}
}

func TestGrantedAgentIssuesTVOSProfile(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	owner := f.owner()
	credential := f.granted(owner)
	ctx, _ := f.admit(f.ctx, credential.Secret)
	request := agentRequest(owner, "synthetic-agent-tv-key-0001")
	request.Platform = enrol.PlatformTVOS
	issued, err := f.service.Issue(ctx, request)
	defer clear(issued.Profile)
	if err != nil || !issued.Valid() || issued.Delivery != "issued" || issued.Platform != enrol.PlatformTVOS || issued.Receipt.IssuedByOwnerUserID != owner.user {
		t.Fatalf("tvOS issue = %s/%s err %v", issued.Platform, issued.Delivery, err)
	}
	if checked, accepted := f.redeem(issued.Profile); !checked || !accepted {
		t.Fatalf("tvOS challenge checked=%t accepted=%t", checked, accepted)
	}
}

func TestAgentIssuanceRefusalMatrix(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	// Credentials that were never given the capability do not reach the route:
	// no use is recorded and no rate is spent.
	for name, scopes := range map[string][]apitoken.Scope{
		"agent credential without it": {apitoken.AgentOperations},
		"read-scoped token":           {apitoken.FleetRead, apitoken.PolicyRead},
		"fleet-configuration token":   {apitoken.FleetConfigExport, apitoken.FleetConfigPlan},
		"fleet-apply token":           {apitoken.FleetConfigApply},
	} {
		minted := f.mint(f.ctx, f.owner(), scopes...)
		if _, err := f.tokens.AdmitGrantedAgent(f.ctx, minted.Secret, agentIssueRoute, apitoken.AgentEnrolmentProfiles); !errors.Is(err, apitoken.ErrForbidden) {
			t.Errorf("%s admission = %v, want ErrForbidden", name, err)
		}
		if f.count(`SELECT (SELECT count(*) FROM api_token_audit_events WHERE operation='use' AND subject_token_id=$1)+(SELECT count(*) FROM api_tokens WHERE id=$1 AND (last_used_at IS NOT NULL OR rate_window_requests<>0))`, minted.Token.ID) != 0 {
			t.Errorf("%s spent something", name)
		}
	}
	// An ordinary agent admission on this credential never satisfies the
	// service, so a route mounted without the capability check still refuses.
	plain := f.owner()
	ordinary := f.mint(f.ctx, plain, apitoken.AgentOperations)
	actor, err := f.tokens.AdmitAgent(f.ctx, ordinary.Secret, agentIssueRoute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Issue(as(f.ctx, actor, authz.IdentityManage), agentRequest(plain, uuid.NewString())); !errors.Is(err, ErrForbidden) {
		t.Errorf("issue without the capability = %v", err)
	}

	losses := map[string]string{
		"revoked":            `UPDATE api_tokens SET revoked_at=clock_timestamp(),revoked_by_user_id=$1 WHERE created_by_user_id=$1`,
		"expired":            `UPDATE api_tokens SET created_at=created_at-interval '2 hours',expires_at=clock_timestamp()-interval '1 second' WHERE created_by_user_id=$1`,
		"capability removed": `DELETE FROM api_token_scopes WHERE scope='agent:enrolment-profiles' AND token_id IN (SELECT id FROM api_tokens WHERE created_by_user_id=$1)`,
		"owner demoted":      `UPDATE access_assignments SET role='operator' WHERE user_id=(SELECT id FROM users WHERE id=$1 FOR UPDATE)`,
		"owner disabled":     `UPDATE users SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`,
		"identity disabled":  `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE user_id=$1`,
	}
	for name, loss := range losses {
		t.Run(name, func(t *testing.T) {
			owner := f.owner()
			credential := f.granted(owner)
			// Admitted, then the grant is lost before the issuing transaction.
			ctx, _ := f.admit(f.ctx, credential.Secret)
			before, signatures := f.issuances(), f.signer.calls
			f.exec(loss, owner.user)
			if _, err := f.service.Issue(ctx, agentRequest(owner, uuid.NewString())); !errors.Is(err, ErrForbidden) {
				t.Errorf("issue after admission = %v, want ErrForbidden", err)
			}
			if _, err := f.tokens.AdmitGrantedAgent(f.ctx, credential.Secret, agentIssueRoute, apitoken.AgentEnrolmentProfiles); !errors.Is(err, apitoken.ErrForbidden) && !errors.Is(err, apitoken.ErrUnauthorized) {
				t.Errorf("next admission = %v, want refused", err)
			}
			if f.issuances() != before || f.signer.calls != signatures {
				t.Error("a refused issue signed or stored something")
			}
		})
	}

	t.Run("loss before replay", func(t *testing.T) {
		owner := f.owner()
		credential := f.granted(owner)
		request := agentRequest(owner, uuid.NewString())
		ctx, _ := f.admit(f.ctx, credential.Secret)
		if _, err := f.service.Issue(ctx, request); err != nil {
			t.Fatal(err)
		}
		again, _ := f.admit(f.ctx, credential.Secret)
		f.exec(losses["revoked"], owner.user)
		if _, err := f.service.Issue(again, request); !errors.Is(err, ErrForbidden) {
			t.Errorf("replay after revocation = %v", err)
		}
	})

	t.Run("substituted principal", func(t *testing.T) {
		owner, other := f.owner(), f.owner()
		credential := f.granted(owner)
		before := f.issuances()
		ctx, _ := f.admit(f.ctx, credential.Secret)
		if _, err := f.service.Issue(ctx, agentRequest(other, uuid.NewString())); !errors.Is(err, ErrForbidden) {
			t.Errorf("another Owner's id = %v", err)
		}
		withSession := agentRequest(owner, uuid.NewString())
		withSession.SessionID = owner.browser.SessionID
		if _, err := f.service.Issue(ctx, withSession); !errors.Is(err, ErrForbidden) {
			t.Errorf("a delegated call carrying a session = %v", err)
		}
		admitted, err := f.tokens.AdmitGrantedAgent(f.ctx, credential.Secret, agentIssueRoute, apitoken.AgentEnrolmentProfiles)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.service.Issue(as(f.ctx, admitted, authz.FleetRead), agentRequest(owner, uuid.NewString())); !errors.Is(err, ErrForbidden) {
			t.Errorf("a use admitted for another capability = %v", err)
		}
		admitted.UseID = uuid.New()
		if _, err := f.service.Issue(as(f.ctx, admitted, authz.IdentityManage), agentRequest(owner, uuid.NewString())); !errors.Is(err, ErrForbidden) {
			t.Errorf("a use that was never admitted = %v", err)
		}
		// An admission for issuance cannot stand in for another lifecycle route
		// using the same capability. An admission for the right route reaches
		// the domain refusal for the missing target instead.
		target := uuid.New()
		retire := agentRequest(owner, uuid.NewString())
		retire.IdempotencyDigest, retire.RequestFingerprint = Digests(uuid.NewString(), &target)
		operationCredential := f.mint(f.ctx, owner, apitoken.AgentOperations)
		for _, tc := range []struct {
			operation string
			call      func(context.Context) error
		}{
			{"POST /api/v1/mdm/enrolment-retirements", func(ctx context.Context) error {
				_, err := f.service.Retire(ctx, RetirementRequest{IssueRequest: retire, EnrolmentID: target})
				return err
			}},
			{"POST /api/v1/mdm/enrolment-channel-releases", func(ctx context.Context) error {
				_, err := f.service.Release(ctx, releaseRequest(agentRequest(owner, ""), target))
				return err
			}},
		} {
			if err := tc.call(ctx); !errors.Is(err, ErrForbidden) {
				t.Errorf("%s with issue admission = %v, want forbidden", tc.operation, err)
			}
			use, err := f.tokens.AdmitAgent(f.ctx, operationCredential.Secret, tc.operation)
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.call(as(f.ctx, use, authz.IdentityManage)); !errors.Is(err, ErrConflict) {
				t.Errorf("%s with matching admission = %v, want missing target conflict", tc.operation, err)
			}
		}
		if f.issuances() != before {
			t.Error("a refused call stored something")
		}
	})
}

// A profile is a bearer secret the credential's holder has. Withdrawing the
// credential withdraws every profile it issued that no device has used.
func TestAgentIssuedProfileEndsWhenItsCredentialLosesTheGrant(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	for name, loss := range map[string]string{
		"revoked":            `UPDATE api_tokens SET revoked_at=clock_timestamp(),revoked_by_user_id=created_by_user_id WHERE id=$2 AND created_by_user_id=$1`,
		"expired":            `UPDATE api_tokens SET created_at=created_at-interval '2 hours',expires_at=clock_timestamp()-interval '1 second' WHERE id=$2 AND created_by_user_id=$1`,
		"capability removed": `DELETE FROM api_token_scopes WHERE scope='agent:enrolment-profiles' AND token_id=$2 AND $1::uuid IS NOT NULL`,
		"owner demoted":      `UPDATE access_assignments SET role='operator' WHERE user_id=(SELECT id FROM users WHERE id=$1 FOR UPDATE) AND $2::uuid IS NOT NULL`,
		"owner disabled":     `UPDATE users SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1 AND $2::uuid IS NOT NULL`,
		"identity disabled":  `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE user_id=$1 AND $2::uuid IS NOT NULL`,
		"owner without role": `DELETE FROM access_assignments WHERE user_id=$1 AND $2::uuid IS NOT NULL`,
	} {
		t.Run(name, func(t *testing.T) {
			owner, bystander := f.owner(), f.owner()
			credential, other := f.granted(owner), f.granted(bystander)
			used, unused := f.issue(owner, credential.Secret), f.issue(owner, credential.Secret)
			foreign := f.issue(bystander, other.Secret)
			if _, accepted := f.redeem(used.Profile); !accepted {
				t.Fatal("a live credential's profile was refused")
			}
			f.exec(loss, owner.user, credential.Token.ID)
			list, err := f.service.ListIssued(f.ctx, bystander.session)
			if err != nil {
				t.Fatal(err)
			}
			states := map[uuid.UUID]string{}
			for _, item := range list {
				states[item.IssuanceID] = item.State
			}
			if states[unused.Receipt.IssuanceID] != "withdrawn" || states[used.Receipt.IssuanceID] != "used" || states[foreign.Receipt.IssuanceID] != "unused" {
				t.Errorf("listed states = %s, %s, %s", states[unused.Receipt.IssuanceID], states[used.Receipt.IssuanceID], states[foreign.Receipt.IssuanceID])
			}
			if checked, accepted := f.redeem(unused.Profile); checked || accepted {
				t.Errorf("profile after the loss checked=%t accepted=%t", checked, accepted)
			}
			if f.count(`SELECT count(*) FROM mdm_scep_challenges c JOIN mdm_profile_issuance_receipts r ON r.challenge_sha256=c.digest WHERE r.id=$1 AND c.consumed_at IS NULL`, unused.Receipt.IssuanceID) != 1 {
				t.Error("a refused profile was consumed")
			}
			if _, accepted := f.redeem(foreign.Profile); !accepted {
				t.Error("another credential's profile was refused")
			}
		})
	}
	// A browser issuance has no credential to lose: revoking its Owner's agent
	// credentials leaves it as it is today.
	owner := f.owner()
	f.granted(owner)
	owner.browser.IdempotencyDigest, owner.browser.RequestFingerprint = Digests(uuid.NewString(), nil)
	own, err := f.service.Issue(f.ctx, owner.browser)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`UPDATE api_tokens SET revoked_at=clock_timestamp(),revoked_by_user_id=$1 WHERE created_by_user_id=$1`, owner.user)
	if _, accepted := f.redeem(own.Profile); !accepted {
		t.Error("revoking a credential withdrew a browser issuance")
	}
}

func TestAgentIssuanceIsRateLimitedPerCredential(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	limits, err := AgentIssueLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	owner := f.owner()
	credential := f.granted(owner)
	first := agentRequest(owner, uuid.NewString())
	ctx, _ := f.admit(f.ctx, credential.Secret)
	if _, err := f.service.Issue(ctx, first); err != nil {
		t.Fatal(err)
	}
	for range limits.ProfilesPerWindow - 2 {
		f.issue(owner, credential.Secret)
	}
	// One place is left; concurrent requests cannot share it.
	const racers = 4
	errs := make([]error, racers)
	var wait sync.WaitGroup
	for i := range errs {
		racing, _ := f.admit(f.ctx, credential.Secret)
		wait.Go(func() {
			_, errs[i] = f.service.Issue(racing, agentRequest(owner, uuid.NewString()))
		})
	}
	wait.Wait()
	won := 0
	for _, err := range errs {
		var limited *RateLimitedError
		switch {
		case err == nil:
			won++
		case !errors.As(err, &limited) || limited.RetryAfter < 1 || limited.RetryAfter > limits.WindowSeconds:
			t.Errorf("limited issue = %v", err)
		}
	}
	if won != 1 {
		t.Errorf("%d of %d racers took the last place, want 1", won, racers)
	}
	if n := f.count(`SELECT count(*) FROM mdm_profile_issuance_receipts WHERE actor_user_id=$1`, owner.user); n != limits.ProfilesPerWindow {
		t.Errorf("%d profiles issued, want %d", n, limits.ProfilesPerWindow)
	}
	// A replay issues nothing, so the limit does not refuse it.
	again, _ := f.admit(f.ctx, credential.Secret)
	if replay, err := f.service.Issue(again, first); err != nil || replay.Delivery != "not-reissued" {
		t.Errorf("replay at the limit = %s %v", replay.Delivery, err)
	}
	// Another credential and the Owner's own browser have their own budgets.
	f.issue(owner, f.granted(owner).Secret)
	if _, err := f.service.Issue(f.ctx, owner.browser); err != nil {
		t.Errorf("browser issue at the credential's limit = %v", err)
	}
	// The window moves on.
	f.exec(`UPDATE mdm_profile_issuance_receipts SET issued_at=issued_at-make_interval(secs=>$2),expires_at=expires_at-make_interval(secs=>$2) WHERE actor_user_id=$1`, owner.user, limits.WindowSeconds)
	f.issue(owner, credential.Secret)
}

// A grant minted on a session the sign-in itself made follows the issuer's
// active identity, for the credential and for the profiles it already issued.
func TestAgentIssuanceFollowsTheSignedInIssuer(t *testing.T) {
	f := newAgentFixture(t)
	signedInOwner := func() agentOwner {
		user := uuid.New()
		f.exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user)
		identity := testdb.EnsureIdentity(f.ctx, t, f.h.MigrationPool(), user)
		var minted auth.OIDCGeneralSessionV1
		if err := storepkg.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) (err error) {
			minted, err = auth.MintOIDCGeneralSessionV1(f.ctx, tx, user, identity, rand.Reader)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return agentOwner{user: user, session: minted.Session}
	}
	owner := signedInOwner()
	credential := f.mint(f.ctx, owner, apitoken.AgentOperations, apitoken.AgentEnrolmentProfiles)
	ctx, _ := f.admit(f.ctx, credential.Secret)
	issued, err := f.service.Issue(ctx, agentRequest(owner, uuid.NewString()))
	if err != nil || issued.Delivery != "issued" || issued.Receipt.IssuedByOwnerUserID != owner.user {
		t.Fatalf("issue = %s %v", issued.Delivery, err)
	}
	if _, accepted := f.redeem(issued.Profile); !accepted {
		t.Error("a signed-in Owner's credential issued an unusable profile")
	}
	// Losing the identity between admission and issue ends it.
	pending, _ := f.admit(f.ctx, credential.Secret)
	unused, err := f.service.Issue(pending, agentRequest(owner, uuid.NewString()))
	if err != nil {
		t.Fatal(err)
	}
	lost, _ := f.admit(f.ctx, credential.Secret)
	f.exec(`UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE user_id=$1`, owner.user)
	if _, err := f.service.Issue(lost, agentRequest(owner, uuid.NewString())); !errors.Is(err, ErrForbidden) {
		t.Errorf("issue after the identity ended = %v", err)
	}
	if checked, accepted := f.redeem(unused.Profile); checked || accepted {
		t.Errorf("profile after the identity ended checked=%t accepted=%t", checked, accepted)
	}
}

func TestAgentIssueLimitsAreStrict(t *testing.T) {
	limits, err := AgentIssueLimitsV1()
	if err != nil || limits.window() != profileLifetime {
		t.Fatalf("embedded limits = %+v %v, want a window of one profile lifetime", limits, err)
	}
	for name, raw := range map[string]string{
		"unknown field":    `{"formatVersion":1,"profilesPerWindow":1,"windowSeconds":900,"listedProfiles":1,"more":1}`,
		"version":          `{"formatVersion":2,"profilesPerWindow":1,"windowSeconds":900,"listedProfiles":1}`,
		"no profiles":      `{"formatVersion":1,"profilesPerWindow":0,"windowSeconds":900,"listedProfiles":1}`,
		"window too short": `{"formatVersion":1,"profilesPerWindow":1,"windowSeconds":899,"listedProfiles":1}`,
		"window too long":  `{"formatVersion":1,"profilesPerWindow":1,"windowSeconds":86401,"listedProfiles":1}`,
		"no list":          `{"formatVersion":1,"profilesPerWindow":1,"windowSeconds":900,"listedProfiles":0}`,
		"trailing":         `{"formatVersion":1,"profilesPerWindow":1,"windowSeconds":900,"listedProfiles":1}{}`,
	} {
		if _, err := parseAgentIssueLimits([]byte(raw)); !errors.Is(err, errAgentIssueLimits) {
			t.Errorf("%s = %v", name, err)
		}
	}
	if message := (&RateLimitedError{RetryAfter: 7}).Error(); !strings.Contains(message, "7 seconds") {
		t.Errorf("message = %q", message)
	}
}
