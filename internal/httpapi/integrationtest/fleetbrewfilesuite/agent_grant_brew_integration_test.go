package fleetbrewfilesuite

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/brewconfiguration"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrorassignment"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrormaterialization"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/remediation"
	"github.com/m7kni/brewmdm-control-plane/internal/vettedcommand"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// The embedded interfaces are never called: those routes are not under test,
// they only have to be mountable.
type brewWaveTwoReads struct{ httpapi.OwnerWaveTwoReads }
type brewWaveTwoCompliance struct{ httpapi.OwnerComplianceRead }
type brewTermsEvidence struct {
	httpapi.PolicyTermEvidenceReporter
}
type brewTermsConformance struct {
	httpapi.PolicyTermConformanceReader
}
type brewTermsRemediator struct{ httpapi.PolicyTermRemediator }
type brewAgentAuthority struct{ httpapi.AgentSessionAuthorizer }

const (
	brewOrigin        = "https://console.example.test"
	brewArtefactSHA   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	brewMirrorURL     = "https://mirror.example.test/v2/homebrew/core/wget/blobs/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	brewUpstreamURL   = "https://upstream.example.test/homebrew/wget.arm64_sonoma.bottle.tar.gz"
	brewPolicySection = `{"admission":"open","allowed":[],"required":[],"prohibited":[]}`
	brewGlobalBody    = `{"enabled":false,"minimumSeverity":"high","minimumConfidence":0.9,"minimumDwellSeconds":3600,"maximumEvidenceAgeSeconds":86400,"remediateKnownExploited":false,"manualHalted":false,"expectedRevision":%d}`
)

// brewCase is one newly delegated route. build returns the request path and
// body, creating through the browser any fixture the request needs.
type brewCase struct {
	name   string
	method string
	route  string // the route pattern the use is recorded under
	keyed  bool   // the route requires an Idempotency-Key
	want   int
	build  func() (path, body string)
	verify func(resource string) // the domain record names the issuing Owner
}

// TestBrewAgentGrantDelegatesBrewRoutes covers the brew, policy and
// remediation write routes open to an agent credential. For every route the
// issuing Owner's browser and the agent get the same status; the agent's
// effect is attributed to its exact use and the domain record names the
// issuing Owner; a grant revoked after admission is refused by the service's
// own recheck with the same admitted use and changes nothing; and a grant
// whose issuer lost the Owner role or was disabled is refused without effect.
func TestBrewAgentGrantDelegatesBrewRoutes(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	ctx, h, owner := f.ctx, f.h, f.owner
	pool := h.ApplicationPool()
	tokens, err := apitoken.NewServiceWithRateLimit(pool, apitoken.RateLimit{Requests: 1000, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	brews := brewfile.NewService(pool, f.policy, audit.NewPostgresAppender())
	configurations := brewconfiguration.NewService(pool)
	mirrors := mirrorassignment.NewService(mirrorassignment.NewPostgresRepository(pool))
	materialiser := mirrormaterialization.NewService(mirrormaterialization.NewPostgresRepository(pool, nil))
	remediations := remediation.NewStore(pool)
	checks := vettedcommand.NewService(pool, nil)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "brew-agent-test", Ready: fleetHTTPReady{}, BrowserOrigin: brewOrigin, BrowserSessions: sessions,
		APITokens:              &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: brewOrigin},
		Brewfiles:              &httpapi.BrewfileRoutesConfig{Sessions: sessions, Service: brews, ExpectedOrigin: brewOrigin},
		OwnerBrewConfiguration: &httpapi.OwnerBrewConfigurationRoutesConfig{Sessions: sessions, Service: configurations, ExpectedOrigin: brewOrigin},
		OwnerMirrorAssignment:  &httpapi.OwnerMirrorAssignmentRoutesConfig{Sessions: sessions, Service: mirrors, ExpectedOrigin: brewOrigin},
		MirrorMaterialization:  &httpapi.MirrorMaterializationRoutesConfig{Sessions: sessions, Authority: brewAgentAuthority{}, Service: materialiser, ExpectedOrigin: brewOrigin},
		Remediation:            &httpapi.RemediationRoutesConfig{Sessions: sessions, Service: remediations, ExpectedOrigin: brewOrigin},
		VettedCommands:         &httpapi.VettedCommandRoutesConfig{Sessions: sessions, Service: checks, ExpectedOrigin: brewOrigin, RequestBytes: 1 << 16},
		OwnerWaveTwo:           &httpapi.OwnerWaveTwoRoutesConfig{Sessions: sessions, Reads: brewWaveTwoReads{}, Activation: f.policy, Compliance: brewWaveTwoCompliance{}, ExpectedOrigin: brewOrigin, CursorUTF8Bytes: 4096, ResponseBytes: 1 << 20},
		PolicyTerms:            &httpapi.PolicyTermRoutesConfig{Sessions: sessions, AgentAuthority: brewAgentAuthority{}, Evidence: brewTermsEvidence{}, Activation: f.policy, Conformance: brewTermsConformance{}, Remediation: brewTermsRemediator{}, Ceilings: opsVersionCeilings{}, CeilingAuthoring: f.policy, ExpectedOrigin: brewOrigin, ResponseBytes: 1 << 20},
	})
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tokenDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", credentials.SessionToken)
	csrfDigest := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
	if _, err := pool.Exec(ctx, "UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1", owner.ID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body, key string) *http.Request {
		var payload io.Reader
		if body != "" {
			payload = strings.NewReader(body)
		}
		r := httptest.NewRequest(method, path, payload)
		if method != http.MethodGet && method != http.MethodDelete {
			r.Header.Set("Content-Type", "application/json")
		}
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		return r
	}
	serve := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	console := func(method, path, body, key string) *httptest.ResponseRecorder {
		r := request(method, path, body, key)
		addBrowserSessionCredentials(r, credentials.SessionToken, credentials.CSRFToken)
		r.Header.Set("Origin", brewOrigin)
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		return serve(r)
	}
	bearer := func(secret, method, path, body, key string) *httptest.ResponseRecorder {
		r := request(method, path, body, key)
		r.Header.Set("Authorization", "Bearer "+secret)
		return serve(r)
	}
	mint := func(issuer auth.Session) apitoken.Minted {
		t.Helper()
		minted, err := tokens.Mint(ctx, issuer, apitoken.MintInput{Name: "brew " + uuid.NewString()[:8], Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return minted
	}
	grant := mint(owner)
	key := func() string { return "brew-key-" + uuid.NewString() }
	scalar := func(query string, args ...any) string {
		t.Helper()
		var value string
		if err := pool.QueryRow(ctx, query, args...).Scan(&value); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return value
	}

	// Fixtures, all made through the browser Owner or its services.
	var mirrorRevision uint64 = 100
	newAssignment := func() (raw []byte, id string, revision uint64) {
		t.Helper()
		mirrorRevision++
		id = uuid.NewString()
		raw = []byte(fmt.Sprintf(`{"schemaId":"urn:brewmdm:protocol:homebrew-mirror-assignment:v1","protocolVersion":1,"instanceId":"%s","assignmentId":"%s","assignmentRevision":%d,"materialisationPlanId":"%s","materialisationPlanDigest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","configuration":{"schemaId":"urn:brewmdm:protocol:homebrew-mirror-configuration:v1","protocolVersion":1,"apiBaseURL":"https://mirror.example.test/homebrew/api","artifactBaseURL":"https://mirror.example.test/homebrew/v2","packageKind":"formula","artifactDomainNoFallback":true,"publicAPIFallback":"forbidden","publicEgress":"forbidden","sourceBuildFallback":"forbidden"}}`, f.instance, id, mirrorRevision, uuid.NewString()))
		return raw, id, mirrorRevision
	}
	assignmentBody := func(raw []byte) string {
		return `{"assignment":` + string(raw) + `,"endpointIds":["` + f.endpoint() + `"]}`
	}
	policyRevision := func() uint64 {
		var revision int64
		if err := pool.QueryRow(ctx, "SELECT current_baseline_revision FROM policy_state WHERE singleton").Scan(&revision); err != nil {
			t.Fatal(err)
		}
		return uint64(revision) // #nosec G115 -- the column is constrained to be non-negative.
	}
	newCheck := func() string {
		t.Helper()
		body := fmt.Sprintf(`{"name":"Check %s","description":"fixture","subcommand":"list","target":null,"targetEndpointIds":["%s"]}`, uuid.NewString()[:8], f.endpoint())
		w := console("POST", "/api/v1/vetted-commands", body, "")
		var created struct{ ID string }
		if w.Code != 201 || json.NewDecoder(w.Body).Decode(&created) != nil {
			t.Fatalf("seed check: %d %s", w.Code, w.Body)
		}
		return created.ID
	}
	newSchedule := func() string {
		t.Helper()
		id := uuid.NewString()
		if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO operation_schedules(id,creator_user_id,command_kind,package_kind,package_identity,not_before,not_after,state,created_at) VALUES($1,$2,'homebrew-install','formula','homebrew/core/jq',clock_timestamp(),clock_timestamp()+interval '1 hour','pending',clock_timestamp())`, id, owner.UserID); err != nil {
			t.Fatal(err)
		}
		return id
	}
	newBrewfile := func() string {
		t.Helper()
		set, err := brews.Create(ctx, owner, brewfile.CreateInput{Name: "Activate " + uuid.NewString()[:8], Source: "brew \"git\"\n"})
		if err != nil {
			t.Fatal(err)
		}
		return set.ID
	}
	newGroup := func() string { return f.consoleGroup("Group " + uuid.NewString()[:8]) }
	seedAssignment := func() (raw []byte, id string, revision uint64) {
		t.Helper()
		raw, id, revision = newAssignment()
		if w := console("POST", "/api/v1/homebrew-mirror-assignments", assignmentBody(raw), key()); w.Code != 201 {
			t.Fatalf("seed assignment: %d %s", w.Code, w.Body)
		}
		return raw, id, revision
	}
	jobInput := func() mirrormaterialization.MaterialisationJobInput {
		t.Helper()
		raw, id, revision := seedAssignment()
		decoded, err := protocol.DecodeHomebrewMirrorAssignmentV1(raw)
		if err != nil {
			t.Fatal(err)
		}
		return mirrormaterialization.MaterialisationJobInput{AssignmentID: id, AssignmentRevision: revision, AssignmentDigest: protocol.AssignmentDigestV1(raw),
			MaterialisationPlanID: decoded.MaterialisationPlanID, MaterialisationDigest: decoded.MaterialisationPlanDigest, FormulaName: "homebrew/core/wget", BottleTag: "arm64_sonoma",
			UpstreamURL: brewUpstreamURL, ArtefactSHA256: brewArtefactSHA, MirrorURL: brewMirrorURL}
	}
	ownerRecord := func(query, resource string) {
		t.Helper()
		if got := scalar(query, resource); got != owner.UserID {
			t.Fatalf("record %s names %q, want the issuing Owner %s", resource, got, owner.UserID)
		}
	}
	policyRecord := func(resource string) {
		t.Helper()
		ownerRecord("SELECT activated_by_owner_user_id::text FROM policy_baselines WHERE id=$1::uuid", resource)
	}
	remediationRecord := func(resource string) {
		t.Helper()
		ownerRecord("SELECT actor_user_id::text FROM remediation_configuration_audit WHERE id=$1::uuid", resource)
	}
	remediationSettings := func() remediation.Settings {
		t.Helper()
		settings, err := remediations.List(ctx, owner)
		if err != nil {
			t.Fatal(err)
		}
		return settings
	}
	cases := []brewCase{
		{name: "brew configuration", method: "POST", route: "POST /api/v1/brew-configuration", want: 201,
			build: func() (string, string) { return "/api/v1/brew-configuration", `{"targetGroup":null,"settings":[]}` },
			verify: func(id string) {
				ownerRecord("SELECT created_by_user_id::text FROM brew_configuration_sets WHERE id=$1::uuid", id)
			}},
		{name: "brewfile activation", method: "POST", route: "POST /api/v1/brewfiles/{brewfileId}/activate", keyed: true, want: 200,
			build: func() (string, string) {
				return "/api/v1/brewfiles/" + newBrewfile() + "/activate", fmt.Sprintf(`{"expectedRevision":%d}`, policyRevision())
			},
			verify: policyRecord},
		{name: "mirror assignment", method: "POST", route: "POST /api/v1/homebrew-mirror-assignments", keyed: true, want: 201,
			build: func() (string, string) {
				raw, _, _ := newAssignment()
				return "/api/v1/homebrew-mirror-assignments", assignmentBody(raw)
			},
			verify: func(id string) {
				ownerRecord("SELECT created_by_owner_user_id::text FROM mirror_assignments WHERE assignment_id=$1::uuid", id)
			}},
		{name: "materialisation job", method: "POST", route: "POST /api/v1/homebrew-mirror-materialisation-jobs", want: 201,
			build: func() (string, string) {
				in := jobInput()
				return "/api/v1/homebrew-mirror-materialisation-jobs", fmt.Sprintf(`{"assignmentId":"%s","assignmentRevision":%d,"assignmentDigest":"%s","materialisationPlanId":"%s","materialisationPlanDigest":"%s","formulaName":"homebrew/core/wget","bottleTag":"arm64_sonoma","upstreamUrl":"%s","artefactSha256":"%s","mirrorUrl":"%s"}`,
					in.AssignmentID, in.AssignmentRevision, in.AssignmentDigest, in.MaterialisationPlanID, in.MaterialisationDigest, in.UpstreamURL, in.ArtefactSHA256, in.MirrorURL)
			},
			verify: func(id string) {
				ownerRecord("SELECT created_by_owner_user_id::text FROM mirror_materialisation_jobs WHERE materialisation_job_id=$1::uuid", id)
			}},
		{name: "policy activation", method: "POST", route: "POST /api/v1/policy/activate", keyed: true, want: 200,
			build: func() (string, string) {
				return "/api/v1/policy/activate", fmt.Sprintf(`{"expectedRevision":%d,"formulae":%s,"casks":%s}`, policyRevision(), brewPolicySection, brewPolicySection)
			},
			verify: policyRecord},
		{name: "policy terms activation", method: "POST", route: "POST /api/v1/policy/terms/activate", keyed: true, want: 200,
			build: func() (string, string) {
				return "/api/v1/policy/terms/activate", fmt.Sprintf(`{"expectedRevision":%d,"formulae":%s,"casks":%s,"forbiddenLicences":[],"forbiddenPackages":[],"allowedTaps":[]}`, policyRevision(), brewPolicySection, brewPolicySection)
			},
			verify: policyRecord},
		{name: "clear failure halt", method: "POST", route: "POST /api/v1/remediation/failure-halt/clear", want: 204,
			build: func() (string, string) { return "/api/v1/remediation/failure-halt/clear", "" }, verify: remediationRecord},
		{name: "remediation global", method: "PUT", route: "PUT /api/v1/remediation/global", want: 204,
			build: func() (string, string) {
				return "/api/v1/remediation/global", fmt.Sprintf(brewGlobalBody, remediationSettings().Revision)
			}, verify: remediationRecord},
		{name: "remediation group exclusion", method: "PUT", route: "PUT /api/v1/remediation/group-exclusions", want: 204,
			build: func() (string, string) {
				return "/api/v1/remediation/group-exclusions", fmt.Sprintf(`{"groupId":"%s","excluded":true}`, newGroup())
			}, verify: remediationRecord},
		{name: "remediation package exclusion", method: "PUT", route: "PUT /api/v1/remediation/package-exclusions", want: 204,
			build: func() (string, string) {
				return "/api/v1/remediation/package-exclusions", fmt.Sprintf(`{"identity":"homebrew/core/%s","excluded":true}`, uuid.NewString()[:8])
			}, verify: remediationRecord},
		{name: "remediation promotion", method: "PUT", route: "PUT /api/v1/remediation/promotions/{ring}", want: 204,
			build: func() (string, string) {
				return "/api/v1/remediation/promotions/early", `{"enabled":true,"reason":"fixture promotion"}`
			}, verify: remediationRecord},
		{name: "remediation ring", method: "PUT", route: "PUT /api/v1/remediation/rings/{ring}", want: 204,
			build: func() (string, string) {
				var revision int64
				for _, item := range remediationSettings().Items {
					if item.Ring == remediation.RingCanary {
						revision = item.Revision
						break
					}
				}
				return "/api/v1/remediation/rings/canary", fmt.Sprintf(`{"enabled":true,"waveLimit":5,"rateWindowSeconds":3600,"expectedRevision":%d}`, revision)
			}, verify: remediationRecord},
		{name: "save vetted command", method: "POST", route: "POST /api/v1/vetted-commands", want: 201,
			build: func() (string, string) {
				return "/api/v1/vetted-commands", fmt.Sprintf(`{"name":"Check %s","description":"fixture","subcommand":"list","target":null,"targetEndpointIds":["%s"]}`, uuid.NewString()[:8], f.endpoint())
			},
			verify: func(id string) {
				ownerRecord("SELECT created_by_user_id::text FROM vetted_commands WHERE id=$1::uuid", id)
			}},
		{name: "vetted command groups", method: "PUT", route: "PUT /api/v1/vetted-commands/{checkId}/groups", want: 200,
			build: func() (string, string) {
				return "/api/v1/vetted-commands/" + newCheck() + "/groups", fmt.Sprintf(`{"groupIds":["%s"]}`, newGroup())
			},
			verify: func(id string) {
				ownerRecord("SELECT assigned_by_user_id::text FROM vetted_command_group_targets WHERE vetted_command_id=$1::uuid AND removed_at IS NULL LIMIT 1", id)
			}},
	}
	send := func(c brewCase, secret string) *httptest.ResponseRecorder {
		path, body := c.build()
		k := ""
		if c.keyed {
			k = key()
		}
		if secret == "" {
			return console(c.method, path, body, k)
		}
		return bearer(secret, c.method, path, body, k)
	}
	lastUse := func(route string) uuid.UUID {
		t.Helper()
		var use uuid.UUID
		if err := pool.QueryRow(ctx, `SELECT id FROM api_token_audit_events WHERE operation='use' AND actor_token_id=$1 AND actor_user_id=$2 AND request_operation=$3 ORDER BY occurred_at DESC, id DESC LIMIT 1`, grant.Token.ID, owner.UserID, route).Scan(&use); err != nil {
			t.Fatalf("no recorded use of %s: %v", route, err)
		}
		return use
	}

	// (a) Twin requests: the same status, and the agent's effect is attributed.
	for _, c := range cases {
		browser := send(c, "")
		if browser.Code != c.want {
			t.Fatalf("%s: browser Owner got %d %s, want %d", c.name, browser.Code, browser.Body, c.want)
		}
		agent := send(c, grant.Secret)
		if agent.Code != browser.Code {
			t.Fatalf("%s: agent got %d %s, browser Owner got %d", c.name, agent.Code, agent.Body, browser.Code)
		}
		use := lastUse(c.route)
		var resource string
		if err := pool.QueryRow(ctx, "SELECT resource_id::text FROM api_agent_resource_effects WHERE use_event_id=$1", use).Scan(&resource); err != nil {
			t.Fatalf("%s: agent effect is not attributed to its use: %v", c.name, err)
		}
		c.verify(resource)
		eventType := ""
		switch c.route {
		case "POST /api/v1/brewfiles/{brewfileId}/activate", "POST /api/v1/policy/activate", "POST /api/v1/policy/terms/activate":
			eventType = string(audit.PolicyActivated)
		case "POST /api/v1/homebrew-mirror-assignments":
			eventType = string(audit.HomebrewMirrorAssignmentPublished)
		}
		if eventType != "" && scalar("SELECT count(*)::text FROM audit_events e JOIN api_agent_domain_events d ON d.event_id=e.id WHERE d.use_event_id=$1 AND e.event_type=$2 AND e.actor_user_id=$3 AND e.subject_id=$4::uuid", use, eventType, owner.UserID, resource) != "1" {
			t.Fatalf("%s: no %s audit event naming the Owner is linked to the use", c.name, eventType)
		}
	}
	// Sibling routes whose authority is not delegated never admit the grant.
	adoption := "/api/v1/brewfiles/" + uuid.NewString() + "/publication-adoption"
	if w := bearer(grant.Secret, "POST", adoption, "{}", ""); w.Code != 400 && w.Code != 401 {
		t.Errorf("sibling %s admitted a grant: %d", adoption, w.Code)
	}

	// (b) Service rechecks. Each admitted use succeeds once before
	// revocation. The same use, context and session are then refused by the
	// service's in-transaction recheck, and no row changes.
	admit := func(route string, capability authz.Capability) (context.Context, auth.Session) {
		t.Helper()
		admitted, err := tokens.AdmitAgent(ctx, grant.Secret, route)
		if err != nil {
			t.Fatal(err)
		}
		session := auth.Session{UserID: owner.UserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(grant.Token.ID), UseID: admitted.UseID, Capability: capability}}
		return audit.WithAgentUse(auth.WithAdmittedAgent(ctx, session), admitted.UseID), session
	}
	digest := func() []byte {
		value := make([]byte, 32)
		if _, err := rand.Read(value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	section := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: []string{}, Prohibited: []string{}}
	activatePolicy := func(c context.Context, s auth.Session) error {
		input, err := policy.NewAuthoringInputWithTermsAndAdministratorContact(section, section, nil, nil, nil, nil)
		if err != nil {
			return err
		}
		request, err := policy.NewAgentActivationRequest(s, policyRevision(), endpoint.IdempotencyDigest(digest()), endpoint.RequestFingerprint(digest()), input)
		if err != nil {
			return err
		}
		_, err = f.policy.Activate(c, request)
		return err
	}
	// The Owner grant may associate an existing schedule, with the committed
	// association linked to the credential use. It may also change the groups of
	// an already scheduled check, as its issuing Owner may.
	associations := func(check string) string {
		return scalar("SELECT count(*)::text FROM vetted_command_schedule_associations WHERE vetted_command_id=$1::uuid", check)
	}
	groupTargets := func(check string) string {
		return scalar("SELECT count(*)::text||'/'||count(*) FILTER (WHERE removed_at IS NULL)::text FROM vetted_command_group_targets WHERE vetted_command_id=$1::uuid", check)
	}
	unscheduled, schedule := newCheck(), newSchedule()
	if w := bearer(grant.Secret, "POST", "/api/v1/vetted-commands/"+unscheduled+"/schedules/"+schedule, "{}", ""); w.Code != 204 {
		t.Fatalf("grant associating a schedule: %d %s, want 204", w.Code, w.Body)
	}
	if associations(unscheduled) != "1" || scalar(`SELECT count(*)::text FROM api_agent_resource_effects r JOIN api_token_audit_events u ON u.id=r.use_event_id WHERE r.resource_id=$1 AND u.actor_token_id=$2 AND u.actor_user_id=$3 AND u.request_operation='POST /api/v1/vetted-commands/{checkId}/schedules/{scheduleId}'`, unscheduled, grant.Token.ID, owner.UserID) != "1" {
		t.Fatal("the association did not commit with its Owner and credential attribution")
	}
	scheduled := newCheck()
	if w := console("POST", "/api/v1/vetted-commands/"+scheduled+"/schedules/"+newSchedule(), "{}", ""); w.Code != 204 {
		t.Fatalf("browser Owner associating a schedule: %d %s", w.Code, w.Body)
	}
	if w := bearer(grant.Secret, "PUT", "/api/v1/vetted-commands/"+scheduled+"/groups", fmt.Sprintf(`{"groupIds":["%s"]}`, newGroup()), ""); w.Code != 200 {
		t.Errorf("grant changing a scheduled check's groups: %d %s, want 200", w.Code, w.Body)
	}
	if after := groupTargets(scheduled); after != "1/1" {
		t.Fatalf("a scheduled check's groups after the grant's change = %s, want 1/1", after)
	}
	if w := console("PUT", "/api/v1/vetted-commands/"+scheduled+"/groups", fmt.Sprintf(`{"groupIds":["%s"]}`, newGroup()), ""); w.Code != 200 {
		t.Fatalf("browser Owner changing a scheduled check's groups: %d %s", w.Code, w.Body)
	}

	type recheck struct {
		name          string
		before, after func() error
		refuse        error
	}
	var rechecks []recheck
	// make builds the fixtures of one call eagerly and returns the call.
	add := func(name, route string, capability authz.Capability, refuse error, build func() func(context.Context, auth.Session) error) {
		t.Helper()
		useCtx, useSession := admit(route, capability)
		first, second := build(), build()
		rechecks = append(rechecks, recheck{name: name, refuse: refuse,
			before: func() error { return first(useCtx, useSession) },
			after:  func() error { return second(useCtx, useSession) }})
	}
	add("brew configuration", "POST /api/v1/brew-configuration", authz.BrewConfigurationManage, brewconfiguration.ErrForbidden, func() func(context.Context, auth.Session) error {
		return func(c context.Context, s auth.Session) error {
			_, err := configurations.Create(c, s, brewconfiguration.CreateInput{Settings: []protocol.BrewConfigurationSettingV1{}})
			return err
		}
	})
	add("brewfile activation", "POST /api/v1/brewfiles/{brewfileId}/activate", authz.BrewfilesManage, brewfile.ErrForbidden, func() func(context.Context, auth.Session) error {
		id := newBrewfile()
		return func(c context.Context, s auth.Session) error {
			_, err := brews.Activate(c, s, brewfile.ActivateInput{ID: id, ExpectedRevision: policyRevision(), IdempotencyDigest: endpoint.IdempotencyDigest(digest()), RequestFingerprint: endpoint.RequestFingerprint(digest())})
			return err
		}
	})
	add("mirror assignment", "POST /api/v1/homebrew-mirror-assignments", authz.PolicyActivate, mirrorassignment.ErrUnauthorized, func() func(context.Context, auth.Session) error {
		endpoints := []string{f.endpoint()}
		return func(c context.Context, s auth.Session) error {
			// A later revision than any fixture published meanwhile.
			raw, _, _ := newAssignment()
			return mirrors.PublishMirrorAssignment(c, s, raw, endpoints, digest(), digest())
		}
	})
	add("materialisation job", "POST /api/v1/homebrew-mirror-materialisation-jobs", authz.PolicyActivate, mirrormaterialization.ErrUnauthorized, func() func(context.Context, auth.Session) error {
		in := jobInput()
		return func(c context.Context, s auth.Session) error {
			_, err := materialiser.CreateMaterialisationJob(c, s, in)
			return err
		}
	})
	same := func() func(context.Context, auth.Session) error { return activatePolicy }
	add("policy activation", "POST /api/v1/policy/activate", authz.PolicyActivate, policy.ErrActivationForbidden, same)
	add("policy terms activation", "POST /api/v1/policy/terms/activate", authz.PolicyActivate, policy.ErrActivationForbidden, same)
	add("clear failure halt", "POST /api/v1/remediation/failure-halt/clear", authz.RemediationManage, remediation.ErrForbidden, func() func(context.Context, auth.Session) error {
		return func(c context.Context, s auth.Session) error { return remediations.ClearFailureHalt(c, s) }
	})
	add("remediation global", "PUT /api/v1/remediation/global", authz.RemediationManage, remediation.ErrForbidden, func() func(context.Context, auth.Session) error {
		revision := remediationSettings().Revision
		return func(c context.Context, s auth.Session) error {
			return remediations.SetGlobal(c, s, remediation.GlobalControls{MinimumSeverity: remediation.SeverityHigh, MinimumConfidence: 0.9, MinimumDwellSeconds: 3600, MaximumEvidenceAgeSeconds: 86400, ExpectedRevision: revision})
		}
	})
	add("remediation group exclusion", "PUT /api/v1/remediation/group-exclusions", authz.RemediationManage, remediation.ErrForbidden, func() func(context.Context, auth.Session) error {
		group := newGroup()
		return func(c context.Context, s auth.Session) error { return remediations.SetGroupExcluded(c, s, group, true) }
	})
	add("remediation package exclusion", "PUT /api/v1/remediation/package-exclusions", authz.RemediationManage, remediation.ErrForbidden, func() func(context.Context, auth.Session) error {
		return func(c context.Context, s auth.Session) error {
			return remediations.SetPackageExcluded(c, s, "homebrew/core/"+uuid.NewString()[:8], true)
		}
	})
	add("remediation promotion", "PUT /api/v1/remediation/promotions/{ring}", authz.RemediationManage, remediation.ErrForbidden, func() func(context.Context, auth.Session) error {
		return func(c context.Context, s auth.Session) error {
			return remediations.SetPromotion(c, s, remediation.RingBroad, true, "recheck")
		}
	})
	add("remediation ring", "PUT /api/v1/remediation/rings/{ring}", authz.RemediationManage, remediation.ErrForbidden, func() func(context.Context, auth.Session) error {
		return func(c context.Context, s auth.Session) error {
			return remediations.SetRing(c, s, remediation.RingEarly, true, 7, 3600, 0)
		}
	})
	add("save vetted command", "POST /api/v1/vetted-commands", authz.VettedCommandsManage, vettedcommand.ErrForbidden, func() func(context.Context, auth.Session) error {
		endpoints := []string{f.endpoint()}
		return func(c context.Context, s auth.Session) error {
			_, err := checks.Save(c, s, vettedcommand.SaveInput{Name: "Recheck " + uuid.NewString()[:8], Description: "fixture", Subcommand: command.CommandList, TargetEndpointIDs: endpoints})
			return err
		}
	})
	add("vetted command groups", "PUT /api/v1/vetted-commands/{checkId}/groups", authz.VettedCommandsManage, vettedcommand.ErrForbidden, func() func(context.Context, auth.Session) error {
		check, group := newCheck(), newGroup()
		return func(c context.Context, s auth.Session) error {
			_, err := checks.SetGroups(c, s, check, []string{group})
			return err
		}
	})
	for _, check := range rechecks {
		if err := check.before(); err != nil {
			t.Fatalf("%s before revocation: %v", check.name, err)
		}
	}
	if w := console("DELETE", "/api/v1/access/api-tokens/"+grant.Token.ID, "", ""); w.Code != 204 {
		t.Fatalf("console revocation: %d %s", w.Code, w.Body)
	}
	tables := []string{"brew_configuration_sets", "brewfiles", "brewfile_policy_contributions", "policy_baselines", "policy_activation_receipts", "mirror_assignments", "mirror_materialisation_jobs",
		"remediation_configuration_audit", "remediation_global_settings", "remediation_ring_settings", "remediation_ring_promotions", "remediation_package_exclusions", "remediation_group_exclusions",
		"vetted_commands", "vetted_command_group_targets", "vetted_command_schedule_associations", "audit_events", "api_agent_resource_effects", "api_agent_domain_events"}
	snapshot := func() string {
		t.Helper()
		var all strings.Builder
		for _, table := range tables {
			var rows string
			// #nosec G202 -- table is one of the fixed names above.
			if err := h.AdminPool().QueryRow(ctx, "SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text), '[]'::jsonb)::text FROM "+table+" AS r").Scan(&rows); err != nil {
				t.Fatal(err)
			}
			all.WriteString(table + "=" + rows + "\n")
		}
		return all.String()
	}
	for _, check := range rechecks {
		before := snapshot()
		if err := check.after(); !errors.Is(err, check.refuse) {
			t.Errorf("%s after revocation with the same admitted use: %v, want %v", check.name, err, check.refuse)
		}
		if snapshot() != before {
			t.Errorf("%s: a revoked use changed rows", check.name)
		}
	}
	// After revocation the bearer gets 401 at every route.
	for _, c := range cases {
		path, body := c.build()
		k := ""
		if c.keyed {
			k = key()
		}
		before := snapshot()
		if w := bearer(grant.Secret, c.method, path, body, k); w.Code != 401 {
			t.Errorf("%s: revoked grant got %d, want 401", c.name, w.Code)
		}
		if snapshot() != before {
			t.Errorf("%s: a revoked grant changed rows", c.name)
		}
	}

	// (c) Disabling the issuer or losing both Owner and Admin roles ends the
	// grant (issue #89, 07-credential-lifecycle.md).
	for _, loss := range []string{"UPDATE users SET state='disabled' WHERE id=$1", "UPDATE access_assignments SET role='operator' WHERE user_id=$1"} {
		issuer := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
		lost := mint(issuer)
		if _, err := h.MigrationPool().Exec(ctx, loss, issuer.UserID); err != nil {
			t.Fatal(err)
		}
		for _, c := range cases {
			path, body := c.build()
			k := ""
			if c.keyed {
				k = key()
			}
			before := snapshot()
			if w := bearer(lost.Secret, c.method, path, body, k); w.Code != 403 {
				t.Errorf("%s with %s: grant got %d %s, want 403", c.name, loss, w.Code, w.Body)
			}
			if snapshot() != before {
				t.Errorf("%s with %s: a grant without Owner authority changed rows", c.name, loss)
			}
		}
	}
	// The credential itself is stored only as a digest.
	for _, table := range []string{"api_tokens", "api_token_audit_events", "api_agent_resource_effects", "api_agent_domain_events", "audit_events", "remediation_configuration_audit"} {
		var leaked int
		// #nosec G202 -- table is one of the fixed names above.
		if err := h.AdminPool().QueryRow(ctx, "SELECT count(*) FROM "+table+" AS r WHERE strpos(to_jsonb(r)::text, $1) > 0", grant.Secret).Scan(&leaked); err != nil || leaked != 0 {
			t.Fatalf("%s rows carrying the bearer value=%d (%v)", table, leaked, err)
		}
	}
}
