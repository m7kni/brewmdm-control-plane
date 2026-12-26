package fleetbrewfilesuite

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
)

type mdmlayerNoDevices struct{}

func (mdmlayerNoDevices) LatestDevices(context.Context, pgx.Tx) (map[string][]softwareupdate.LatestDevice, bool, error) {
	return map[string][]softwareupdate.LatestDevice{}, true, nil
}

const mdmlayerOrigin = "https://console.example.test"

// TestMdmlayerAgentGrantDelegatesLayerCohortAndUpdateLatestRoutes covers the
// layering, cohort reconcile, enforce-latest intent and declarative-management
// enable routes open to an agent credential: the issuing Owner's browser and
// the agent get the same result, the agent's effect is attributed to its exact
// use, and a revoked, demoted or disabled grant is refused with no effect.
func TestMdmlayerAgentGrantDelegatesLayerCohortAndUpdateLatestRoutes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startAPITokenHarness(t)
	pool := h.ApplicationPool()
	owner := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
	tokens, err := apitoken.NewServiceWithRateLimit(pool, apitoken.RateLimit{Requests: 1000, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	authoring := layercompose.NewAuthoring(pool, nil, nil)
	correlation, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	cohorts, err := cohort.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	latest, err := softwareupdate.NewLatestOwner(pool, mdmlayerNoDevices{})
	if err != nil {
		t.Fatal(err)
	}
	declarations := declarative.NewOperatorService(pool, audit.NewPostgresAppender(), false)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "agent-test", Ready: fleetHTTPReady{}, BrowserOrigin: mdmlayerOrigin, BrowserSessions: sessions,
		APITokens:       &httpapi.APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: mdmlayerOrigin},
		MDMLayer:        &httpapi.MDMLayerRoutesConfig{Sessions: sessions, Authoring: authoring, Correlation: correlation, Control: layercompose.NewControlWriter(pool), ExpectedOrigin: mdmlayerOrigin, UploadBytes: 1 << 16, PageItems: 100},
		MDMCohorts:      &httpapi.MDMCohortRoutesConfig{Sessions: sessions, Service: cohorts, ExpectedOrigin: mdmlayerOrigin},
		MDMUpdateLatest: &httpapi.MDMUpdateLatestRoutesConfig{Sessions: sessions, Service: latest, ExpectedOrigin: mdmlayerOrigin},
		MDMDeclarations: &httpapi.MDMDeclarationRoutesConfig{Sessions: sessions, Authority: declarations, Service: declarations, ExpectedOrigin: mdmlayerOrigin},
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
		r.Header.Set("Origin", mdmlayerOrigin)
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
		minted, err := tokens.Mint(ctx, issuer, apitoken.MintInput{Name: "mdmlayer " + uuid.NewString()[:8], Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return minted
	}
	grant := mint(owner)
	lastUse := func(route string) uuid.UUID {
		t.Helper()
		var use uuid.UUID
		if err := pool.QueryRow(ctx, `SELECT id FROM api_token_audit_events WHERE operation='use' AND actor_token_id=$1 AND actor_user_id=$2 AND request_operation=$3 ORDER BY occurred_at DESC, id DESC LIMIT 1`, grant.Token.ID, owner.UserID, route).Scan(&use); err != nil {
			t.Fatalf("no recorded use of %s: %v", route, err)
		}
		return use
	}
	attributed := func(route, want string) {
		t.Helper()
		var resource string
		if err := pool.QueryRow(ctx, `SELECT resource_id::text FROM api_agent_resource_effects WHERE use_event_id=$1`, lastUse(route)).Scan(&resource); err != nil || resource != want {
			t.Fatalf("%s attributed to %q (%v), want %s", route, resource, err, want)
		}
	}
	same := func(name, method, browserPath, agentPath, browserBody, agentBody, key string, want int) *httptest.ResponseRecorder {
		t.Helper()
		browserKey, agentKey := key, key
		if key != "" {
			browserKey, agentKey = "browser-"+key, "agent-"+key
		}
		browser := console(method, browserPath, browserBody, browserKey)
		if browser.Code != want {
			t.Fatalf("%s: browser Owner got %d %s, want %d", name, browser.Code, browser.Body, want)
		}
		agent := bearer(grant.Secret, method, agentPath, agentBody, agentKey)
		if agent.Code != browser.Code {
			t.Fatalf("%s: agent got %d %s, browser Owner got %d", name, agent.Code, agent.Body, browser.Code)
		}
		return agent
	}

	// Fixtures: one group with a layer priority, and one cohort publication.
	newGroup := func() string {
		t.Helper()
		id := uuid.NewString()
		if _, err := h.MigrationPool().Exec(ctx, `WITH g AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),clock_timestamp()) RETURNING id) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) SELECT id,1,$2,decode(repeat('22',32),'hex'),$3,clock_timestamp() FROM g`, id, "Layer group "+id[:8], owner.UserID); err != nil {
			t.Fatal(err)
		}
		if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_layer_group_priorities(group_id,priority,priority_revision,assigned_by_user_id,assigned_at) VALUES($1,0,1,$2,clock_timestamp())`, id, owner.UserID); err != nil {
			t.Fatal(err)
		}
		return id
	}
	publication := func() string {
		t.Helper()
		preview, id := uuid.NewString(), uuid.NewString()
		if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_cohort_previews(id,actor_user_id,session_id,request,source_digest,decisions,created_at,expires_at,source_snapshot) VALUES($1,$2,$3,'{}','\x`+strings.Repeat("11", 32)+`','{}',clock_timestamp(),clock_timestamp()+interval '1 hour',pg_current_snapshot())`, preview, owner.UserID, owner.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_cohort_publications(id,preview_id,actor_user_id,session_id,credential_id,published_at) VALUES($1,$2,$3,$4,$5,clock_timestamp())`, id, preview, owner.UserID, owner.ID, uuid.NewString()); err != nil {
			t.Fatal(err)
		}
		return id
	}
	create := func(group, display, absent string) string {
		return `{"authoringKind":"profile","selector":{"kind":"group","groupId":"` + group + `"},"displayName":"` + display + `","claim":{"absentKeys":["opaque/profile/` + absent + `"]}}`
	}
	const retract = `{"state":"retracted"}`
	latestBody := func(revision string) string {
		return `{"delayDays":3,"deadlineTime":"17:00:00","majorUpgrades":"include","expectedRevision":` + revision + `}`
	}
	const enableBody = `{"acknowledgeIrreversible":true}`
	missing := uuid.NewString()

	// Layer assignments: create, then revise (retract) the created assignment.
	browserGroup, agentGroup := newGroup(), newGroup()
	var browserCreated, agentCreated struct {
		AssignmentID string `json:"assignmentId"`
	}
	same("create layer assignment", "POST", "/api/v1/mdm/layer-assignments", "/api/v1/mdm/layer-assignments", create(browserGroup, "Browser claim", "com.example.browser"), create(agentGroup, "Agent claim", "com.example.agent"), "layer-create-key-000001", 201)
	if err := pool.QueryRow(ctx, `SELECT id::text FROM mdm_layer_assignments WHERE group_id=$1`, browserGroup).Scan(&browserCreated.AssignmentID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT id::text FROM mdm_layer_assignments WHERE group_id=$1`, agentGroup).Scan(&agentCreated.AssignmentID); err != nil {
		t.Fatal(err)
	}
	attributed("POST /api/v1/mdm/layer-assignments", agentCreated.AssignmentID)
	var revisionActor string
	var revisionUse *uuid.UUID
	var revisionSession *string
	if err := pool.QueryRow(ctx, `SELECT actor_user_id::text,agent_use_id,actor_session_id::text FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=1`, agentCreated.AssignmentID).Scan(&revisionActor, &revisionUse, &revisionSession); err != nil {
		t.Fatal(err)
	}
	if revisionActor != owner.UserID || revisionUse == nil || *revisionUse != lastUse("POST /api/v1/mdm/layer-assignments") || revisionSession != nil {
		t.Fatalf("agent revision actor=%s use=%v session=%v, want the issuing Owner and the exact use", revisionActor, revisionUse, revisionSession)
	}
	same("revise layer assignment", "POST", "/api/v1/mdm/layer-assignments/"+browserCreated.AssignmentID+"/revisions", "/api/v1/mdm/layer-assignments/"+agentCreated.AssignmentID+"/revisions", retract, retract, "layer-revise-key-000001", 202)
	attributed("POST /api/v1/mdm/layer-assignments/{assignmentId}/revisions", agentCreated.AssignmentID)

	// Cohort publication reconcile.
	browserPublication, agentPublication := publication(), publication()
	same("reconcile cohort publication", "POST", "/api/v1/mdm/cohorts/publications/"+browserPublication+"/reconcile", "/api/v1/mdm/cohorts/publications/"+agentPublication+"/reconcile", "{}", "{}", "cohort-reconcile-key-01", 200)
	attributed("POST /api/v1/mdm/cohorts/publications/{publicationId}/reconcile", agentPublication)

	// Enforce-latest intent: the audit event names the Owner and links the use.
	same("set enforce-latest intent", "PUT", "/api/v1/mdm/update-latest/laptop", "/api/v1/mdm/update-latest/server", latestBody("0"), latestBody("0"), "", 200)
	var event uuid.UUID
	var eventActor, setBy string
	if err := pool.QueryRow(ctx, `SELECT d.event_id,a.actor_user_id::text FROM api_agent_domain_events d JOIN audit_events a ON a.id=d.event_id WHERE d.use_event_id=$1 AND a.event_type='mdm.update-latest.intent-set'`, lastUse("PUT /api/v1/mdm/update-latest/{role}")).Scan(&event, &eventActor); err != nil || eventActor != owner.UserID {
		t.Fatalf("intent audit linked to the use: actor=%q err=%v, want the issuing Owner", eventActor, err)
	}
	if err := pool.QueryRow(ctx, `SELECT set_by_user_id::text FROM mdm_update_latest_intents WHERE role='server'`).Scan(&setBy); err != nil || setBy != owner.UserID {
		t.Fatalf("intent set by %q (%v), want the issuing Owner", setBy, err)
	}
	attributed("PUT /api/v1/mdm/update-latest/{role}", event.String())

	// Declarative-management enable: the browser Owner and the agent are both
	// admitted to the route and get the same refusal for an unknown enrolment.
	same("enable declarative management", "POST", "/api/v1/mdm/enrolments/"+missing+"/declarative-management", "/api/v1/mdm/enrolments/"+missing+"/declarative-management", enableBody, enableBody, "enable-ddm-key-0000001", 409)
	lastUse("POST /api/v1/mdm/enrolments/{enrolmentId}/declarative-management")

	// The service rechecks the grant in its own transaction: each admitted
	// use succeeds once, then the same use and session are refused after
	// revocation and nothing changes.
	admit := func(route string) (context.Context, auth.Session) {
		t.Helper()
		admitted, err := tokens.AdmitAgent(ctx, grant.Secret, route)
		if err != nil {
			t.Fatal(err)
		}
		session := auth.Session{UserID: owner.UserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(grant.Token.ID), UseID: admitted.UseID, Capability: authz.OperationsCreate}}
		return audit.WithAgentUse(auth.WithAdmittedAgent(ctx, session), admitted.UseID), session
	}
	type recheck struct {
		name   string
		call   func(late bool) error
		refuse error
	}
	var rechecks []recheck
	add := func(name, route string, refuse error, call func(context.Context, auth.Session, bool) error) {
		useCtx, useSession := admit(route)
		rechecks = append(rechecks, recheck{name: name, refuse: refuse, call: func(late bool) error { return call(useCtx, useSession, late) }})
	}
	revokeGroup := newGroup()
	add("layer create", "POST /api/v1/mdm/layer-assignments", layercompose.ErrForbidden, func(c context.Context, s auth.Session, late bool) error {
		_, err := authoring.Create(c, s, layercompose.AssignmentInput{SelectorKind: "group", GroupID: uuid.MustParse(revokeGroup), DisplayName: map[bool]string{false: "Recheck early", true: "Recheck late"}[late], AbsentKeys: []string{"opaque/profile/com.example." + map[bool]string{false: "early", true: "late"}[late]}}, map[bool]string{false: "recheck-create-early-01", true: "recheck-create-late-001"}[late])
		return err
	})
	reviseTarget := newGroup()
	var reviseAssignment layercompose.AssignmentRevision
	var seed layercompose.AssignmentRevision
	seedCtx, seedSession := admit("POST /api/v1/mdm/layer-assignments")
	if seed, err = authoring.Create(seedCtx, seedSession, layercompose.AssignmentInput{SelectorKind: "group", GroupID: uuid.MustParse(reviseTarget), DisplayName: "Revise target", AbsentKeys: []string{"opaque/profile/com.example.target"}}, "recheck-seed-key-0001"); err != nil {
		t.Fatal(err)
	}
	reviseAssignment = seed
	add("layer revise", "POST /api/v1/mdm/layer-assignments/{assignmentId}/revisions", layercompose.ErrForbidden, func(c context.Context, s auth.Session, late bool) error {
		_, err := authoring.Revise(c, s, reviseAssignment.AssignmentID, layercompose.RevisionInput{State: "retracted"}, map[bool]string{false: "recheck-revise-early-1", true: "recheck-revise-late-01"}[late])
		return err
	})
	reconcileTarget := publication()
	add("cohort reconcile", "POST /api/v1/mdm/cohorts/publications/{publicationId}/reconcile", cohort.ErrForbidden, func(c context.Context, s auth.Session, _ bool) error {
		_, err := cohorts.ReconcilePublication(c, s, reconcileTarget)
		return err
	})
	add("update-latest set", "PUT /api/v1/mdm/update-latest/{role}", softwareupdate.ErrLatestForbidden, func(c context.Context, s auth.Session, late bool) error {
		revision := int64(1)
		if late {
			revision = 2
		}
		_, err := latest.Set(c, s, softwareupdate.LatestSetRequest{Role: "server", Intent: softwareupdate.LatestIntent{DelayDays: 5, DeadlineTime: "18:00:00", MajorUpgrades: softwareupdate.MajorUpgradesInclude}, ExpectedRevision: revision})
		return err
	})
	for _, check := range rechecks {
		if err := check.call(false); err != nil {
			t.Fatalf("%s before revocation: %v", check.name, err)
		}
	}
	if w := console("DELETE", "/api/v1/access/api-tokens/"+grant.Token.ID, "", ""); w.Code != 204 {
		t.Fatalf("console revocation: %d %s", w.Code, w.Body)
	}
	tables := []string{"mdm_layer_assignments", "mdm_layer_assignment_revisions", "mdm_layer_triggers", "mdm_update_latest_intents", "mdm_cohort_publications", "mdm_commands", "audit_events", "api_agent_resource_effects", "api_agent_domain_events"}
	snapshot := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		for _, table := range tables {
			var rows string
			// #nosec G202 -- table is one of the fixed names above.
			if err := h.AdminPool().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text), '[]'::jsonb)::text FROM `+table+` AS r`).Scan(&rows); err != nil {
				t.Fatal(err)
			}
			out[table] = rows
		}
		return out
	}
	unchanged := func(name string, before map[string]string) {
		t.Helper()
		for table, rows := range snapshot() {
			if rows != before[table] {
				t.Errorf("%s changed %s", name, table)
			}
		}
	}
	revoked := snapshot()
	for _, check := range rechecks {
		if err := check.call(true); !errors.Is(err, check.refuse) {
			t.Errorf("%s after revocation with the same admitted use: %v, want %v", check.name, err, check.refuse)
		}
	}
	unchanged("a revoked use", revoked)
	routes := []struct{ method, path, body, key string }{
		{"POST", "/api/v1/mdm/layer-assignments", create(newGroup(), "Late claim", "com.example.late"), "late-layer-create-00001"},
		{"POST", "/api/v1/mdm/layer-assignments/" + agentCreated.AssignmentID + "/revisions", retract, "late-layer-revise-00001"},
		{"POST", "/api/v1/mdm/cohorts/publications/" + agentPublication + "/reconcile", "{}", "late-reconcile-0000001"},
		{"PUT", "/api/v1/mdm/update-latest/laptop", latestBody("1"), ""},
		{"POST", "/api/v1/mdm/enrolments/" + missing + "/declarative-management", enableBody, "late-enable-0000000001"},
	}
	for _, route := range routes {
		if w := bearer(grant.Secret, route.method, route.path, route.body, route.key); w.Code != 401 {
			t.Errorf("revoked grant %s %s: %d, want 401", route.method, route.path, w.Code)
		}
	}
	unchanged("a revoked bearer", revoked)

	// Losing both Owner and Admin roles or disabling the issuer ends the grant
	// (issue #89, 07-credential-lifecycle.md).
	for _, loss := range []string{"UPDATE access_assignments SET role='operator' WHERE user_id=$1", "UPDATE users SET state='disabled' WHERE id=$1"} {
		issuer := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
		lost := mint(issuer)
		if _, err := h.MigrationPool().Exec(ctx, loss, issuer.UserID); err != nil {
			t.Fatal(err)
		}
		before := snapshot()
		for _, route := range routes {
			if w := bearer(lost.Secret, route.method, route.path, route.body, route.key); w.Code != 403 {
				t.Errorf("%s: %s %s got %d, want 403", loss, route.method, route.path, w.Code)
			}
		}
		unchanged(loss, before)
	}
}
