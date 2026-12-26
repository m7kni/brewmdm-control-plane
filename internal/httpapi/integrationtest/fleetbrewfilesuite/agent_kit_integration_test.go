package fleetbrewfilesuite

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const agentKitOrigin = "https://console.example.test"

// agentKit is the shared fixture for the #1603 delegation tests: one
// fresh browser Owner, its agent grant, and a router carrying the area's
// routes beside the API token routes that revoke the grant.
type agentKit struct {
	t        *testing.T
	ctx      context.Context
	h        *testdb.Harness
	pool     *pgxpool.Pool
	sessions *auth.Store
	tokens   *apitoken.Service
	owner    auth.Session
	router   http.Handler
	grant    apitoken.Minted
	session  []byte
	csrf     []byte
}

// newAgentKit composes the router from the area's configuration. configure
// receives the browser session store and the base configuration to extend.
func newAgentKit(t *testing.T, configure func(*agentKit, *httpapi.RouterConfig)) *agentKit {
	t.Helper()
	kit := &agentKit{t: t, ctx: context.Background(), h: startAPITokenHarness(t)}
	kit.pool = kit.h.ApplicationPool()
	kit.owner = seedAPITokenBrowserSession(kit.ctx, t, kit.h, authz.Owner)
	tokens, err := apitoken.NewServiceWithRateLimit(kit.pool, apitoken.RateLimit{Requests: 1000, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	kit.tokens = tokens
	kit.sessions = auth.NewStore(kit.pool)
	config := httpapi.RouterConfig{ReleaseVersion: "agent-test", Ready: fleetHTTPReady{}, BrowserOrigin: agentKitOrigin, BrowserSessions: kit.sessions,
		APITokens: &httpapi.APITokenRoutesConfig{Sessions: kit.sessions, Service: tokens, ExpectedOrigin: agentKitOrigin}}
	configure(kit, &config)
	router, err := httpapi.NewRouter(config)
	if err != nil {
		t.Fatal(err)
	}
	kit.router = router
	credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tokenDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", credentials.SessionToken)
	csrfDigest := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
	if _, err := kit.pool.Exec(kit.ctx, "UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1", kit.owner.ID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	kit.session, kit.csrf = credentials.SessionToken, credentials.CSRFToken
	kit.grant = kit.mint(kit.owner)
	return kit
}

func (kit *agentKit) request(method, path, body, idempotency string) *http.Request {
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

func (kit *agentKit) serve(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	kit.router.ServeHTTP(w, r)
	return w
}

// console sends the request as the issuing Owner's fresh browser session.
func (kit *agentKit) console(method, path, body, idempotency string) *httptest.ResponseRecorder {
	r := kit.request(method, path, body, idempotency)
	addBrowserSessionCredentials(r, kit.session, kit.csrf)
	r.Header.Set("Origin", agentKitOrigin)
	r.Header.Set("Sec-Fetch-Mode", "cors")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	return kit.serve(r)
}

// bearer sends the request with an agent credential and no browser headers.
func (kit *agentKit) bearer(secret, method, path, body, idempotency string) *httptest.ResponseRecorder {
	r := kit.request(method, path, body, idempotency)
	r.Header.Set("Authorization", "Bearer "+secret)
	return kit.serve(r)
}

func (kit *agentKit) decode(w *httptest.ResponseRecorder, into any) {
	kit.t.Helper()
	if err := json.NewDecoder(w.Body).Decode(into); err != nil {
		kit.t.Fatalf("decode %s: %v", w.Body, err)
	}
}

func (kit *agentKit) mint(issuer auth.Session) apitoken.Minted {
	kit.t.Helper()
	minted, err := kit.tokens.Mint(kit.ctx, issuer, apitoken.MintInput{Name: "kit " + uuid.NewString()[:8], Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		kit.t.Fatal(err)
	}
	return minted
}

// lastUse is the newest recorded use of the kit's grant for one route.
func (kit *agentKit) lastUse(route string) uuid.UUID {
	kit.t.Helper()
	var use uuid.UUID
	if err := kit.pool.QueryRow(kit.ctx, `SELECT id FROM api_token_audit_events WHERE operation='use' AND actor_token_id=$1 AND actor_user_id=$2 AND request_operation=$3 ORDER BY occurred_at DESC, id DESC LIMIT 1`, kit.grant.Token.ID, kit.owner.UserID, route).Scan(&use); err != nil {
		kit.t.Fatalf("no recorded use of %s: %v", route, err)
	}
	return use
}

// attributed requires the newest use of route to name want as its resource.
func (kit *agentKit) attributed(route, want string) {
	kit.t.Helper()
	var resource string
	if err := kit.pool.QueryRow(kit.ctx, `SELECT resource_id::text FROM api_agent_resource_effects WHERE use_event_id=$1`, kit.lastUse(route)).Scan(&resource); err != nil || resource != want {
		kit.t.Fatalf("%s attributed to %q (%v), want %s", route, resource, err, want)
	}
}

// domainEvent requires the newest use of route to be linked to a shared
// audit event of eventType whose actor is the issuing Owner.
func (kit *agentKit) domainEvent(route, eventType, subject string) {
	kit.t.Helper()
	var n int
	if err := kit.pool.QueryRow(kit.ctx, `SELECT count(*) FROM api_agent_domain_events d JOIN audit_events e ON e.id=d.event_id
WHERE d.use_event_id=$1 AND ($2='' OR e.event_type=$2) AND e.actor_user_id=$3 AND ($4='' OR e.subject_id::text=$4)`, kit.lastUse(route), eventType, kit.owner.UserID, subject).Scan(&n); err != nil || n != 1 {
		kit.t.Fatalf("%s: %d %s audit events linked to its use (%v), want 1 by the issuing Owner", route, n, eventType, err)
	}
}

// same sends a browser request and its agent twin and requires one status.
func (kit *agentKit) same(name, method, browserPath, agentPath, browserBody, agentBody, key string, want int) *httptest.ResponseRecorder {
	kit.t.Helper()
	browserKey, agentKey := key, key
	if key != "" {
		browserKey, agentKey = "browser-"+key, "agent-"+key
	}
	browser := kit.console(method, browserPath, browserBody, browserKey)
	if want != 0 && browser.Code != want {
		kit.t.Fatalf("%s: browser Owner got %d %s, want %d", name, browser.Code, browser.Body, want)
	}
	agent := kit.bearer(kit.grant.Secret, method, agentPath, agentBody, agentKey)
	if agent.Code != browser.Code {
		kit.t.Fatalf("%s: agent got %d %s, browser Owner got %d", name, agent.Code, agent.Body, browser.Code)
	}
	return agent
}

// admit records one use of the kit's grant for route, as the router would,
// and returns the context and session a service receives for it.
func (kit *agentKit) admit(route string, capability authz.Capability) (context.Context, auth.Session) {
	kit.t.Helper()
	admitted, err := kit.tokens.AdmitAgent(kit.ctx, kit.grant.Secret, route)
	if err != nil {
		kit.t.Fatal(err)
	}
	session := auth.Session{UserID: kit.owner.UserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(kit.grant.Token.ID), UseID: admitted.UseID, Capability: capability}}
	return audit.WithAgentUse(auth.WithAdmittedAgent(kit.ctx, session), admitted.UseID), session
}

// revoke ends the kit's grant through the console.
func (kit *agentKit) revoke() {
	kit.t.Helper()
	if w := kit.console("DELETE", "/api/v1/access/api-tokens/"+kit.grant.Token.ID, "", ""); w.Code != 204 {
		kit.t.Fatalf("console revocation: %d %s", w.Code, w.Body)
	}
}

// lostOwnerGrants returns grants whose issuer was then disabled or demoted
// below Admin (issue #89, 07-credential-lifecycle.md), in that order.
func (kit *agentKit) lostOwnerGrants() []apitoken.Minted {
	kit.t.Helper()
	var lost []apitoken.Minted
	for _, loss := range []string{"UPDATE users SET state='disabled' WHERE id=$1", "UPDATE access_assignments SET role='operator' WHERE user_id=$1"} {
		issuer := seedAPITokenBrowserSession(kit.ctx, kit.t, kit.h, authz.Owner)
		minted := kit.mint(issuer)
		if _, err := kit.h.MigrationPool().Exec(kit.ctx, loss, issuer.UserID); err != nil {
			kit.t.Fatal(err)
		}
		lost = append(lost, minted)
	}
	return lost
}

// snapshot is a per-table content digest of the named tables, for an unchanged
// comparison in a single PostgreSQL round-trip.
func (kit *agentKit) snapshot(tables ...string) map[string]string {
	kit.t.Helper()
	out := make(map[string]string, len(tables))
	if len(tables) == 0 {
		return out
	}
	parts := make([]string, len(tables))
	for i, table := range tables {
		// #nosec G202 -- table names are fixed by the calling test.
		parts[i] = `SELECT '` + table + `'::text AS tbl, encode(sha256(COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text), '[]'::jsonb)::text::bytea), 'hex') AS digest FROM ` + table + ` AS r`
	}
	rows, err := kit.h.AdminPool().Query(kit.ctx, strings.Join(parts, " UNION ALL "))
	if err != nil {
		kit.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var table, digest string
		if err := rows.Scan(&table, &digest); err != nil {
			kit.t.Fatal(err)
		}
		out[table] = digest
	}
	if err := rows.Err(); err != nil {
		kit.t.Fatal(err)
	}
	return out
}

func (kit *agentKit) unchanged(before map[string]string) {
	kit.t.Helper()
	tables := make([]string, 0, len(before))
	for table := range before {
		tables = append(tables, table)
	}
	after := kit.snapshot(tables...)
	for table, rows := range before {
		if after[table] != rows {
			kit.t.Errorf("%s changed after a refused agent call", table)
		}
	}
}

// withGroups mounts the device group routes so a test can create groups
// through the console.
func (kit *agentKit) withGroups(config *httpapi.RouterConfig) {
	const bound = 1 << 20
	config.DeviceGroups = &httpapi.DeviceGroupRoutesConfig{Sessions: kit.sessions, Service: groups.NewService(kit.pool, groups.Limits{PageItems: 100, CursorUTF8Bytes: 4096, ResponseBytes: bound, NameUTF8Bytes: 256, DescriptionUTF8Bytes: 1024, MaximumTargets: 100}),
		ExpectedOrigin: agentKitOrigin, IngressBytes: bound, CursorUTF8Bytes: 4096, ResponseBytes: bound, NameUTF8Bytes: 256, DescriptionUTF8Bytes: 1024, MaximumTargets: 100}
}

// group creates a static device group through the console (withGroups).
func (kit *agentKit) group(name string) string {
	kit.t.Helper()
	var created struct{ Result groups.MutationResult }
	w := kit.console("POST", "/api/v1/device-groups", `{"name":"`+name+`","endpointIds":[]}`, "group-"+uuid.NewString())
	if w.Code != 201 {
		kit.t.Fatalf("seed group: %d %s", w.Code, w.Body)
	}
	kit.decode(w, &created)
	return created.Result.Group.ID
}

// device seeds an active managed endpoint.
func (kit *agentKit) device() string {
	kit.t.Helper()
	id := uuid.NewString()
	if _, err := kit.h.MigrationPool().Exec(kit.ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix) VALUES ($1,$3,'test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, id, kit.owner.UserID, "fixture "+id); err != nil {
		kit.t.Fatal(err)
	}
	return id
}

// emptyJSON sends a bodiless request with a JSON content type, as the
// browser Owner when secret is empty and as that bearer otherwise.
func (kit *agentKit) emptyJSON(secret, method, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.Header.Set("Content-Type", "application/json")
	if secret == "" {
		addBrowserSessionCredentials(r, kit.session, kit.csrf)
		r.Header.Set("Origin", agentKitOrigin)
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	} else {
		r.Header.Set("Authorization", "Bearer "+secret)
	}
	return kit.serve(r)
}
