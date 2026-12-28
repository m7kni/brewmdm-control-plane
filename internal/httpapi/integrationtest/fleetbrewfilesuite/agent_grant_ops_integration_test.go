package fleetbrewfilesuite

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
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
	"github.com/m7kni/brewmdm-control-plane/internal/campaign"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/conformance"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policyterm"
	"github.com/m7kni/brewmdm-control-plane/internal/schedule"
	"github.com/m7kni/brewmdm-control-plane/internal/tap"
	"github.com/m7kni/brewmdm-control-plane/internal/versionceiling"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const opsOrigin = "https://console.example.test"

type opsAgentAuthority struct{}

func (opsAgentAuthority) Authorize(context.Context, endpoint.SessionTokenDigest) (string, error) {
	return "", errors.New("not used")
}

type opsEvidence struct{}

func (opsEvidence) Report(context.Context, string, []byte) (policyterm.EvidenceReceipt, error) {
	return policyterm.EvidenceReceipt{}, errors.New("not used")
}

type opsActivation struct{}

func (opsActivation) Activate(context.Context, policy.ActivationRequest) (policy.ActivationReceipt, error) {
	return policy.ActivationReceipt{}, errors.New("not used")
}

type opsConformance struct{}

func (opsConformance) List(context.Context, auth.Session) (conformance.Page, error) {
	return conformance.Page{}, nil
}

type opsVersionCeilings struct{}

func (opsVersionCeilings) List(context.Context, auth.Session) (versionceiling.Page, error) {
	return versionceiling.Page{}, nil
}

func (opsVersionCeilings) VersionCeilingAuthoring(context.Context, auth.Session, uint64, []protocol.VersionCeilingV1) (policy.AuthoringInput, error) {
	return policy.AuthoringInput{}, errors.New("not used")
}

type opsTapReads struct{}

func (opsTapReads) Taps(context.Context, auth.Session) (ownerread.ObservedTapPage, error) {
	return ownerread.ObservedTapPage{}, nil
}

// TestOpsAgentGrantDelegatesHomebrewOperationWrites covers the Homebrew
// operation writes newly open to an agent credential. The issuing Owner's
// browser and the agent get the same result through the same service and
// policy admission; the agent's effect is attributed to its exact use; a
// refused cask install writes nothing for either; and a revoked, demoted or
// disabled credential is refused without an effect.
func TestOpsAgentGrantDelegatesHomebrewOperationWrites(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startAPITokenHarness(t)
	pool := h.ApplicationPool()
	admin := h.MigrationPool()
	owner := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
	tokens, err := apitoken.NewServiceWithRateLimit(pool, apitoken.RateLimit{Requests: 1000, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	const bound = 1 << 20
	groupService := groups.NewService(pool, groups.Limits{PageItems: 100, CursorUTF8Bytes: 4096, ResponseBytes: bound, NameUTF8Bytes: 256, DescriptionUTF8Bytes: 1024, MaximumTargets: 100})
	commands := command.NewStore(pool)
	opsService := httpapi.NewOwnerOperationServiceWithGroups(commands, 50, groupService)
	campaignService := httpapi.NewOwnerCampaignService(campaign.NewStore(pool, commands), groupService)
	limits := schedule.Limits{PageItems: 50, CursorUTF8Bytes: 128, ResponseBytes: bound, MaximumTargets: 16, MaximumLeadSeconds: 86400, MaximumWindowSeconds: 86400}
	scheduleService, err := schedule.NewService(pool, commands, groupService, limits, audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	tapRecorder, err := tap.NewPostgresAuditRecorder(audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	tapService, err := tap.NewAuthoringService(tap.NewStore(pool, tapRecorder, 16), groupService)
	if err != nil {
		t.Fatal(err)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "agent-test", Ready: fleetHTTPReady{}, BrowserOrigin: opsOrigin, BrowserSessions: sessions,
		APITokens: &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: opsOrigin},
		OwnerOperations: &httpapi.OwnerOperationRoutesConfig{Sessions: sessions, Service: opsService, ExpectedOrigin: opsOrigin, IngressBytes: 4096, CursorUTF8Bytes: 128,
			PackageIdentityUTF8Bytes: 255, MaximumTargets: 16, ResponseBytes: bound},
		OwnerCampaigns: &httpapi.OwnerCampaignRoutesConfig{Sessions: sessions, Service: campaignService, ExpectedOrigin: opsOrigin, IngressBytes: 4096,
			PackageIdentityUTF8Bytes: 255, MaximumTargets: 16, MaximumStages: 8, ResponseBytes: bound},
		OperationSchedules: &httpapi.OperationScheduleRoutesConfig{Sessions: sessions, Service: scheduleService, ExpectedOrigin: opsOrigin, IngressBytes: 4096, Limits: limits},
		Taps:               &httpapi.TapRoutesConfig{Sessions: sessions, Reads: opsTapReads{}, Operations: tapService, ExpectedOrigin: opsOrigin, IngressBytes: 4096, MaximumTargets: 16, ResponseBytes: bound},
		PolicyTerms: &httpapi.PolicyTermRoutesConfig{Sessions: sessions, AgentAuthority: opsAgentAuthority{}, Evidence: opsEvidence{}, Activation: opsActivation{}, Conformance: opsConformance{},
			Remediation: opsService, Ceilings: opsVersionCeilings{}, CeilingAuthoring: opsVersionCeilings{}, ExpectedOrigin: opsOrigin, ResponseBytes: bound},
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
	request := func(method, path, body, idempotency string) *http.Request {
		var payload io.Reader
		if body != "" {
			payload = strings.NewReader(body)
		}
		r := httptest.NewRequest(method, path, payload)
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if idempotency != "" {
			r.Header.Set("Idempotency-Key", idempotency)
		}
		return r
	}
	serve := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	console := func(method, path, body, idempotency string) *httptest.ResponseRecorder {
		r := request(method, path, body, idempotency)
		addBrowserSessionCredentials(r, credentials.SessionToken, credentials.CSRFToken)
		r.Header.Set("Origin", opsOrigin)
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		return serve(r)
	}
	bearer := func(secret, method, path, body, idempotency string) *httptest.ResponseRecorder {
		r := request(method, path, body, idempotency)
		r.Header.Set("Authorization", "Bearer "+secret)
		return serve(r)
	}
	mint := func(issuer auth.Session) apitoken.Minted {
		t.Helper()
		minted, err := tokens.Mint(ctx, issuer, apitoken.MintInput{Name: "ops " + uuid.NewString()[:8], Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return minted
	}
	grant := mint(owner)
	digest := func() []byte {
		value := make([]byte, 32)
		if _, err := rand.Read(value); err != nil {
			t.Fatal(err)
		}
		return value
	}

	// Policy and endpoint fixtures: the minimum a target needs, plus one
	// installed package that the signed policy forbids. The policy names it
	// through homebrew/homebrew-core, which Homebrew reports as homebrew/core.
	publicKey := make([]byte, 65)
	publicKey[0] = 4
	sum := func(label string) []byte { value := sha256.Sum256([]byte(label)); return value[:] }
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at) SELECT 1,instance_id,$1,$2,1,$3,$4,$5,'active',clock_timestamp() FROM brewmdm_instance_identity WHERE singleton", []any{publicKey, sum("root"), make([]byte, 12), make([]byte, 32), make([]byte, 16)}},
		{"INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES($1,1,$2,clock_timestamp(),1,$3,$4)", []any{uuid.New(), owner.UserID, []byte(`{"forbiddenPackages":[{"kind":"formula","identity":"homebrew/homebrew-core/forbidden"}]}`), sum("baseline")}},
		{"UPDATE policy_state SET current_baseline_revision=1,active_signing_epoch=1 WHERE singleton", nil},
	} {
		if _, err := admin.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	newEndpoint := func(forbidden bool) string {
		t.Helper()
		id, keyID := uuid.New(), uuid.New()
		exec("INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')", id, id.String(), owner.UserID)
		exec("INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,$3,'active',clock_timestamp())", keyID, id, []byte(uuid.NewString()))
		exec("INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest) VALUES($1,1,1,1,clock_timestamp(),$2,$3,$4,$5)", id, sum("effective"+id.String()), sum("envelope"+id.String()), []byte("transport"), sum("transport"+id.String()))
		if forbidden {
			observation, evidence := uuid.New(), sum("evidence"+id.String())
			exec("INSERT INTO homebrew_inventory_evidence_descriptors (device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES ($1,$2,'gzip',1,clock_timestamp())", id, evidence)
			exec("INSERT INTO homebrew_inventory_observations (device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome) VALUES ($1,$2,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp(),'test','test',$3,$4,true,'baseline')", id, observation, "hash-"+id.String(), evidence)
			exec("INSERT INTO device_homebrew_inventory_heads (device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at) VALUES ($1,$2,$2,clock_timestamp(),$3,'[]'::jsonb,clock_timestamp())", id, observation, "hash-"+id.String())
			exec("INSERT INTO device_homebrew_inventory_current_packages (device_id,kind,tap_key,token,observation_id,first_observed_at,facts) VALUES ($1,'formula','homebrew/core','forbidden',$2,clock_timestamp(),'{}'::jsonb)", id, observation)
		}
		return id.String()
	}

	// field reads one dotted string field of a JSON response.
	field := func(w *httptest.ResponseRecorder, path ...string) string {
		t.Helper()
		var decoded any
		if err := json.Unmarshal(w.Body.Bytes(), &decoded); err != nil {
			t.Fatalf("response %q: %v", w.Body, err)
		}
		for _, key := range path {
			object, _ := decoded.(map[string]any)
			decoded = object[key]
		}
		value, _ := decoded.(string)
		if value == "" {
			t.Fatalf("response %s has no %v", w.Body, path)
		}
		return value
	}
	lastUse := func(route string) uuid.UUID {
		t.Helper()
		var use uuid.UUID
		if err := pool.QueryRow(ctx, "SELECT id FROM api_token_audit_events WHERE operation='use' AND actor_token_id=$1 AND actor_user_id=$2 AND request_operation=$3 ORDER BY occurred_at DESC, id DESC LIMIT 1", grant.Token.ID, owner.UserID, route).Scan(&use); err != nil {
			t.Fatalf("no recorded use of %s: %v", route, err)
		}
		return use
	}
	// attributed requires the use's single effect row to name the resource and
	// a domain audit event of the issuing Owner to be linked to the use.
	attributed := func(route, want string) {
		t.Helper()
		use := lastUse(route)
		var resource string
		if err := pool.QueryRow(ctx, "SELECT resource_id::text FROM api_agent_resource_effects WHERE use_event_id=$1", use).Scan(&resource); err != nil || resource != want {
			t.Fatalf("%s attributed to %q (%v), want %s", route, resource, err, want)
		}
		var events int
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM api_agent_domain_events d JOIN audit_events e ON e.id=d.event_id WHERE d.use_event_id=$1 AND e.actor_user_id=$2", use, owner.UserID).Scan(&events); err != nil || events < 1 {
			t.Fatalf("%s: audit events of the issuing Owner linked to the use = %d (%v)", route, events, err)
		}
	}
	// same sends one request as the browser Owner and its twin as the agent
	// and requires the same status.
	same := func(name, method, browserPath, agentPath, browserBody, agentBody, key string, want int) (browser, agent *httptest.ResponseRecorder) {
		t.Helper()
		browser = console(method, browserPath, browserBody, "browser-"+key)
		if browser.Code != want {
			t.Fatalf("%s: browser Owner got %d %s, want %d", name, browser.Code, browser.Body, want)
		}
		agent = bearer(grant.Secret, method, agentPath, agentBody, "agent-"+key)
		if agent.Code != browser.Code {
			t.Fatalf("%s: agent got %d %s, browser Owner got %d", name, agent.Code, agent.Body, browser.Code)
		}
		return browser, agent
	}
	body := func(command, kind, identity string, endpoints ...string) string {
		return fmt.Sprintf(`{"schemaVersion":1,"operation":{"kind":%q,"target":{"kind":%q,"identity":%q}},"targetEndpointIds":[%q]}`, command, kind, identity, endpoints[0])
	}
	count := func(table string) int {
		t.Helper()
		var n int
		// #nosec G202 -- table is one of the fixed names below.
		if err := admin.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	const jq = "homebrew/core/jq"

	// Operations: an admitted formula install succeeds for both; a cask
	// install is refused for both, with no operation row written.
	_, agentCreate := same("create operation", "POST", "/api/v1/operations", "/api/v1/operations", body("homebrew-install", "formula", jq, newEndpoint(false)), body("homebrew-install", "formula", jq, newEndpoint(false)), "operation-create-0001", 201)
	agentOperationID := field(agentCreate, "operation", "operationId")
	attributed("POST /api/v1/operations", agentOperationID)
	var creator string
	if err := pool.QueryRow(ctx, "SELECT creator_user_id::text FROM operations WHERE id=$1", agentOperationID).Scan(&creator); err != nil || creator != owner.UserID {
		t.Fatalf("agent operation creator=%q (%v), want the issuing Owner", creator, err)
	}
	operationsBefore := count("operations")
	same("cask install is refused", "POST", "/api/v1/operations", "/api/v1/operations", body("homebrew-install", "cask", "docker", newEndpoint(false)), body("homebrew-install", "cask", "docker", newEndpoint(false)), "operation-cask-0001", 400)
	if after := count("operations"); after != operationsBefore {
		t.Fatalf("a refused cask install wrote %d operation rows", after-operationsBefore)
	}

	// Operation cancel.
	opToCancel := func() string {
		w := console("POST", "/api/v1/operations", body("homebrew-install", "formula", jq, newEndpoint(false)), "seed-operation-"+uuid.NewString())
		if w.Code != 201 {
			t.Fatalf("seed operation: %d %s", w.Code, w.Body)
		}
		return field(w, "operation", "operationId")
	}
	browserOp, agentOp := opToCancel(), opToCancel()
	same("cancel operation", "POST", "/api/v1/operations/"+browserOp+"/cancel", "/api/v1/operations/"+agentOp+"/cancel", "{}", "{}", "operation-cancel-0001", 200)
	attributed("POST /api/v1/operations/{operationId}/cancel", agentOp)

	// Campaigns: create, promote and cancel.
	campaignBody := func(endpoints ...string) string {
		return fmt.Sprintf(`{"schemaVersion":1,"operation":{"kind":"homebrew-install","target":{"kind":"formula","identity":%q}},"targetEndpointIds":[%q,%q],"cumulativeStageBasisPoints":[5000,10000]}`, jq, endpoints[0], endpoints[1])
	}
	_, agentCampaign := same("create campaign", "POST", "/api/v1/operation-campaigns", "/api/v1/operation-campaigns", campaignBody(newEndpoint(false), newEndpoint(false)), campaignBody(newEndpoint(false), newEndpoint(false)), "campaign-create-0001", 201)
	agentCampaignID := field(agentCampaign, "campaign", "campaignId")
	attributed("POST /api/v1/operation-campaigns", agentCampaignID)
	browserCampaignID := ""
	if err := pool.QueryRow(ctx, "SELECT id::text FROM operation_campaigns WHERE id<>$1 ORDER BY created_at DESC LIMIT 1", agentCampaignID).Scan(&browserCampaignID); err != nil {
		t.Fatal(err)
	}
	// Stage one has finished: the campaign waits for promotion.
	awaitPromotion := func(ids ...string) {
		t.Helper()
		for _, id := range ids {
			exec("UPDATE operation_campaigns SET state='awaiting-promotion' WHERE id=$1", id)
		}
	}
	awaitPromotion(browserCampaignID, agentCampaignID)
	same("promote campaign", "POST", "/api/v1/operation-campaigns/"+browserCampaignID+"/promote", "/api/v1/operation-campaigns/"+agentCampaignID+"/promote", "{}", "{}", "campaign-promote-0001", 200)
	attributed("POST /api/v1/operation-campaigns/{campaignId}/promote", agentCampaignID)
	same("cancel campaign", "POST", "/api/v1/operation-campaigns/"+browserCampaignID+"/cancel", "/api/v1/operation-campaigns/"+agentCampaignID+"/cancel", "{}", "{}", "campaign-cancel-0001", 200)
	attributed("POST /api/v1/operation-campaigns/{campaignId}/cancel", agentCampaignID)
	_, agentStopCampaign := same("create stop-remaining campaign", "POST", "/api/v1/operation-campaigns", "/api/v1/operation-campaigns", campaignBody(newEndpoint(false), newEndpoint(false)), campaignBody(newEndpoint(false), newEndpoint(false)), "campaign-stop-create-0001", 201)
	agentStopCampaignID := field(agentStopCampaign, "campaign", "campaignId")
	browserStopCampaignID := ""
	if err := pool.QueryRow(ctx, "SELECT id::text FROM operation_campaigns WHERE id NOT IN ($1,$2,$3) ORDER BY created_at DESC LIMIT 1", browserCampaignID, agentCampaignID, agentStopCampaignID).Scan(&browserStopCampaignID); err != nil {
		t.Fatal(err)
	}
	same("stop remaining campaign batches", "POST", "/api/v1/operation-campaigns/"+browserStopCampaignID+"/stop-remaining", "/api/v1/operation-campaigns/"+agentStopCampaignID+"/stop-remaining", "{}", "{}", "campaign-stop-remaining-0001", 200)
	attributed("POST /api/v1/operation-campaigns/{campaignId}/stop-remaining", agentStopCampaignID)

	// Schedules: create and cancel.
	scheduleBody := func(endpoint string) string {
		now := time.Now().UTC()
		return fmt.Sprintf(`{"schemaVersion":1,"operation":{"kind":"homebrew-install","target":{"kind":"formula","identity":%q}},"targetEndpointIds":[%q],"notBefore":%q,"notAfter":%q}`, jq, endpoint, now.Add(10*time.Minute).Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339))
	}
	_, agentSchedule := same("create schedule", "POST", "/api/v1/operation-schedules", "/api/v1/operation-schedules", scheduleBody(newEndpoint(false)), scheduleBody(newEndpoint(false)), "schedule-create-0001", 201)
	agentScheduleID := field(agentSchedule, "schedule", "id")
	attributed("POST /api/v1/operation-schedules", agentScheduleID)
	var scheduleCreator string
	if err := pool.QueryRow(ctx, "SELECT creator_user_id::text FROM operation_schedules WHERE id=$1", agentScheduleID).Scan(&scheduleCreator); err != nil || scheduleCreator != owner.UserID {
		t.Fatalf("agent schedule creator=%q (%v), want the issuing Owner", scheduleCreator, err)
	}
	browserScheduleID := ""
	if err := pool.QueryRow(ctx, "SELECT id::text FROM operation_schedules WHERE id<>$1 ORDER BY created_at DESC LIMIT 1", agentScheduleID).Scan(&browserScheduleID); err != nil {
		t.Fatal(err)
	}
	same("cancel schedule", "POST", "/api/v1/operation-schedules/"+browserScheduleID+"/cancel", "/api/v1/operation-schedules/"+agentScheduleID+"/cancel", "{}", "{}", "schedule-cancel-0001", 200)
	attributed("POST /api/v1/operation-schedules/{scheduleId}/cancel", agentScheduleID)

	// Tap operations.
	tapBody := func(endpoint string) string {
		return fmt.Sprintf(`{"schemaVersion":1,"tap":{"name":"example/tools","gitRemoteURL":"https://github.com/example/homebrew-tools"},"targetEndpointIds":[%q]}`, endpoint)
	}
	_, agentTap := same("create tap operation", "POST", "/api/v1/tap-operations", "/api/v1/tap-operations", tapBody(newEndpoint(false)), tapBody(newEndpoint(false)), "tap-create-000001", 201)
	attributed("POST /api/v1/tap-operations", field(agentTap, "operationId"))

	// Conformance remediation: an uninstall of an observed forbidden package.
	remediateBody := func(endpoint string) string {
		return fmt.Sprintf(`{"kind":"formula","identity":"homebrew/core/forbidden","endpointIds":[%q]}`, endpoint)
	}
	_, agentRemediation := same("remediate forbidden package", "POST", "/api/v1/conformance/remediate", "/api/v1/conformance/remediate", remediateBody(newEndpoint(true)), remediateBody(newEndpoint(true)), "remediate-create-001", 201)
	attributed("POST /api/v1/conformance/remediate", field(agentRemediation, "operation", "operationId"))
	// A package the policy does not forbid is refused for both.
	unforbidden := func(endpoint string) string {
		return fmt.Sprintf(`{"kind":"formula","identity":"homebrew/core/allowed","endpointIds":[%q]}`, endpoint)
	}
	operationsBefore = count("operations")
	same("remediate an allowed package", "POST", "/api/v1/conformance/remediate", "/api/v1/conformance/remediate", unforbidden(newEndpoint(true)), unforbidden(newEndpoint(true)), "remediate-refuse-01", 409)
	if after := count("operations"); after != operationsBefore {
		t.Fatalf("a refused remediation wrote %d operation rows", after-operationsBefore)
	}

	// The service rechecks the grant in its own transaction. Each use below
	// is admitted and succeeds once before revocation; the same use, context
	// and session are then refused, so the refusal comes from that recheck.
	admit := func(route string, capability authz.Capability) (context.Context, auth.Session) {
		t.Helper()
		admitted, err := tokens.AdmitAgent(ctx, grant.Secret, route)
		if err != nil {
			t.Fatal(err)
		}
		session := auth.Session{UserID: owner.UserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(grant.Token.ID), UseID: admitted.UseID, Capability: capability}}
		return audit.WithAgentUse(auth.WithAdmittedAgent(ctx, session), admitted.UseID), session
	}
	type recheck struct {
		name   string
		before func() error
		after  func() error
		refuse error
	}
	var rechecks []recheck
	add := func(name, route string, capability authz.Capability, refuse error, call func(context.Context, auth.Session, bool) error) {
		t.Helper()
		useCtx, useSession := admit(route, capability)
		rechecks = append(rechecks, recheck{name: name, refuse: refuse,
			before: func() error { return call(useCtx, useSession, false) },
			after:  func() error { return call(useCtx, useSession, true) }})
	}
	create := func(commandKind, kind, identity string, endpoints ...string) httpapi.OwnerOperationCreate {
		return httpapi.OwnerOperationCreate{Command: commandKind, Target: httpapi.OwnerOperationPackage{Kind: kind, Identity: identity}, TargetEndpointIDs: endpoints,
			IdempotencyDigest: endpoint.IdempotencyDigest(digest()), RequestFingerprint: endpoint.RequestFingerprint(digest())}
	}
	mutation := func(id string) httpapi.OwnerCampaignMutation {
		return httpapi.OwnerCampaignMutation{CampaignID: id, IdempotencyDigest: endpoint.IdempotencyDigest(digest()), RequestFingerprint: endpoint.RequestFingerprint(digest())}
	}
	add("operation create", "POST /api/v1/operations", authz.OperationsCreate, httpapi.ErrOwnerOperationForbidden, func(c context.Context, s auth.Session, _ bool) error {
		_, err := opsService.Create(c, s, create("homebrew-install", "formula", jq, newEndpoint(false)))
		return err
	})
	cancelEarly, cancelLate := opToCancel(), opToCancel()
	add("operation cancel", "POST /api/v1/operations/{operationId}/cancel", authz.OperationsCancel, httpapi.ErrOwnerOperationForbidden, func(c context.Context, s auth.Session, late bool) error {
		id := cancelEarly
		if late {
			id = cancelLate
		}
		_, err := opsService.Cancel(c, s, httpapi.OwnerOperationCancel{OperationID: id, IdempotencyDigest: endpoint.IdempotencyDigest(digest()), RequestFingerprint: endpoint.RequestFingerprint(digest())})
		return err
	})
	add("campaign create", "POST /api/v1/operation-campaigns", authz.OperationsCreate, httpapi.ErrOwnerCampaignForbidden, func(c context.Context, s auth.Session, _ bool) error {
		_, err := campaignService.Create(c, s, httpapi.OwnerCampaignCreate{Command: "homebrew-install", Target: httpapi.OwnerOperationPackage{Kind: "formula", Identity: jq},
			TargetEndpointIDs: []string{newEndpoint(false), newEndpoint(false)}, CumulativeStageBasisPoints: []uint64{5000, 10000},
			IdempotencyDigest: endpoint.IdempotencyDigest(digest()), RequestFingerprint: endpoint.RequestFingerprint(digest())})
		return err
	})
	newCampaign := func() string {
		w := console("POST", "/api/v1/operation-campaigns", campaignBody(newEndpoint(false), newEndpoint(false)), "seed-campaign-"+uuid.NewString())
		if w.Code != 201 {
			t.Fatalf("seed campaign: %d %s", w.Code, w.Body)
		}
		return field(w, "campaign", "campaignId")
	}
	promoteEarly, promoteLate, cancelCampaignEarly, cancelCampaignLate, stopCampaignEarly, stopCampaignLate := newCampaign(), newCampaign(), newCampaign(), newCampaign(), newCampaign(), newCampaign()
	awaitPromotion(promoteEarly, promoteLate)
	add("campaign promote", "POST /api/v1/operation-campaigns/{campaignId}/promote", authz.OperationsCreate, httpapi.ErrOwnerCampaignForbidden, func(c context.Context, s auth.Session, late bool) error {
		id := promoteEarly
		if late {
			id = promoteLate
		}
		_, err := campaignService.Promote(c, s, mutation(id))
		return err
	})
	add("campaign cancel", "POST /api/v1/operation-campaigns/{campaignId}/cancel", authz.OperationsCancel, httpapi.ErrOwnerCampaignForbidden, func(c context.Context, s auth.Session, late bool) error {
		id := cancelCampaignEarly
		if late {
			id = cancelCampaignLate
		}
		_, err := campaignService.Cancel(c, s, mutation(id))
		return err
	})
	add("campaign stop remaining", "POST /api/v1/operation-campaigns/{campaignId}/stop-remaining", authz.OperationsCancel, httpapi.ErrOwnerCampaignForbidden, func(c context.Context, s auth.Session, late bool) error {
		id := stopCampaignEarly
		if late {
			id = stopCampaignLate
		}
		_, err := campaignService.StopRemaining(c, s, mutation(id))
		return err
	})
	add("schedule create", "POST /api/v1/operation-schedules", authz.OperationsCreate, schedule.ErrForbidden, func(c context.Context, s auth.Session, _ bool) error {
		now := time.Now().UTC()
		_, err := scheduleService.Create(c, schedule.CreateInput{Session: s, Operation: protocol.HomebrewPolicyOperationV1Install, Target: protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: jq},
			Selector: schedule.TargetSelector{EndpointIDs: []string{newEndpoint(false)}}, NotBefore: now.Add(10 * time.Minute), NotAfter: now.Add(time.Hour), IdempotencyKey: "recheck-" + uuid.NewString()})
		return err
	})
	newSchedule := func() string {
		w := console("POST", "/api/v1/operation-schedules", scheduleBody(newEndpoint(false)), "seed-schedule-"+uuid.NewString())
		if w.Code != 201 {
			t.Fatalf("seed schedule: %d %s", w.Code, w.Body)
		}
		return field(w, "schedule", "id")
	}
	scheduleEarly, scheduleLate := newSchedule(), newSchedule()
	add("schedule cancel", "POST /api/v1/operation-schedules/{scheduleId}/cancel", authz.OperationsCancel, schedule.ErrForbidden, func(c context.Context, s auth.Session, late bool) error {
		id := scheduleEarly
		if late {
			id = scheduleLate
		}
		_, err := scheduleService.Cancel(c, s, id, "recheck-"+uuid.NewString())
		return err
	})
	add("tap operation", "POST /api/v1/tap-operations", authz.SoftwareManage, tap.ErrForbidden, func(c context.Context, s auth.Session, _ bool) error {
		_, err := tapService.Create(c, tap.AuthorInput{OwnerUserID: s.UserID, Agent: &s, IdempotencyDigest: digest(), RequestFingerprint: digest(),
			TapName: "example/tools", GitRemoteURL: "https://github.com/example/homebrew-tools", TargetEndpointIDs: []string{newEndpoint(false)}})
		return err
	})
	add("remediation", "POST /api/v1/conformance/remediate", authz.OperationsCreate, httpapi.ErrOwnerOperationForbidden, func(c context.Context, s auth.Session, _ bool) error {
		_, err := opsService.RemediateForbidden(c, s, create("homebrew-uninstall", "formula", "homebrew/core/forbidden", newEndpoint(true)))
		return err
	})
	for _, check := range rechecks {
		if err := check.before(); err != nil {
			t.Fatalf("%s before revocation: %v", check.name, err)
		}
	}
	// A request for every route, valid but for the credential.
	type routeCall struct{ name, method, path, body, key string }
	spareOp, spareCampaign, spareSchedule := opToCancel(), newCampaign(), newSchedule()
	calls := []routeCall{
		{"POST /api/v1/operations", "POST", "/api/v1/operations", body("homebrew-install", "formula", jq, newEndpoint(false)), "denied-operation-001"},
		{"POST /api/v1/operations/{operationId}/cancel", "POST", "/api/v1/operations/" + spareOp + "/cancel", "{}", "denied-operation-002"},
		{"POST /api/v1/operation-campaigns", "POST", "/api/v1/operation-campaigns", campaignBody(newEndpoint(false), newEndpoint(false)), "denied-campaign-0001"},
		{"POST /api/v1/operation-campaigns/{campaignId}/promote", "POST", "/api/v1/operation-campaigns/" + spareCampaign + "/promote", "{}", "denied-campaign-0002"},
		{"POST /api/v1/operation-campaigns/{campaignId}/cancel", "POST", "/api/v1/operation-campaigns/" + spareCampaign + "/cancel", "{}", "denied-campaign-0003"},
		{"POST /api/v1/operation-campaigns/{campaignId}/stop-remaining", "POST", "/api/v1/operation-campaigns/" + spareCampaign + "/stop-remaining", "{}", "denied-campaign-0004"},
		{"POST /api/v1/operation-schedules", "POST", "/api/v1/operation-schedules", scheduleBody(newEndpoint(false)), "denied-schedule-0001"},
		{"POST /api/v1/operation-schedules/{scheduleId}/cancel", "POST", "/api/v1/operation-schedules/" + spareSchedule + "/cancel", "{}", "denied-schedule-0002"},
		{"POST /api/v1/tap-operations", "POST", "/api/v1/tap-operations", tapBody(newEndpoint(false)), "denied-tap-000000001"},
		{"POST /api/v1/conformance/remediate", "POST", "/api/v1/conformance/remediate", remediateBody(newEndpoint(true)), "denied-remediate-001"},
	}
	tables := []string{"operations", "operation_targets", "operation_create_receipts", "operation_cancel_receipts", "operation_campaigns", "operation_campaign_children",
		"operation_campaign_mutation_receipts", "operation_schedules", "operation_schedule_create_receipts", "operation_schedule_cancel_receipts", "tap_operation_create_receipts",
		"audit_events", "api_agent_resource_effects", "api_agent_domain_events"}
	snapshot := func() map[string]string {
		t.Helper()
		result := map[string]string{}
		for _, table := range tables {
			var rows string
			// #nosec G202 -- table is one of the fixed names above.
			if err := h.AdminPool().QueryRow(ctx, "SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text), '[]'::jsonb)::text FROM "+table+" AS r").Scan(&rows); err != nil {
				t.Fatal(err)
			}
			result[table] = rows
		}
		return result
	}
	unchanged := func(label string, before map[string]string) {
		t.Helper()
		for table, rows := range snapshot() {
			if rows != before[table] {
				t.Errorf("%s: %s changed", label, table)
			}
		}
	}

	if w := console("DELETE", "/api/v1/access/api-tokens/"+grant.Token.ID, "", ""); w.Code != 204 {
		t.Fatalf("console revocation: %d %s", w.Code, w.Body)
	}
	revoked := snapshot()
	for _, check := range rechecks {
		if err := check.after(); !errors.Is(err, check.refuse) {
			t.Errorf("%s after revocation with the same admitted use: %v, want %v", check.name, err, check.refuse)
		}
	}
	unchanged("revoked use", revoked)
	for _, call := range calls {
		if w := bearer(grant.Secret, call.method, call.path, call.body, call.key); w.Code != 401 {
			t.Errorf("revoked grant %s: %d, want 401", call.name, w.Code)
		}
	}
	unchanged("revoked bearer", revoked)

	// Disabling the issuer or losing both Owner and Admin roles ends the grant
	// (issue #89, 07-credential-lifecycle.md).
	for _, loss := range []string{"UPDATE users SET state='disabled' WHERE id=$1", "UPDATE access_assignments SET role='operator' WHERE user_id=$1"} {
		issuer := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
		lost := mint(issuer)
		if _, err := admin.Exec(ctx, loss, issuer.UserID); err != nil {
			t.Fatal(err)
		}
		before := snapshot()
		for _, call := range calls {
			if w := bearer(lost.Secret, call.method, call.path, call.body, call.key); w.Code != 403 {
				t.Errorf("%s: grant on %s got %d %s, want 403", loss, call.name, w.Code, w.Body)
			}
		}
		unchanged(loss, before)
	}
}
