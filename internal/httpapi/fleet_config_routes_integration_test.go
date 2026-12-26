package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// No token authority, validator, planner, or database projection is mocked.
// RouterConfig and process composition remain root-owned separate hunks; this
// test installs the concrete mount into the real router, not a probe handler.
func TestFleetConfigHTTPBearerExportPlanAndReadOnlyState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	files := fstest.MapFS{}
	names, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if strings.HasSuffix(name.Name(), ".sql") {
			raw, e := os.ReadFile("../../db/schema/" + name.Name())
			if e != nil {
				t.Fatal(e)
			}
			files[name.Name()] = &fstest.MapFile{Data: raw}
		}
	}
	source, err := schema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	session := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
	tokens, err := apitoken.NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	mint := func(scope apitoken.Scope) apitoken.Minted {
		m, e := tokens.Mint(ctx, session, apitoken.MintInput{Name: "HTTP fleet", Scopes: []apitoken.Scope{scope}, ExpiresAt: time.Now().Add(time.Hour)})
		if e != nil {
			t.Fatal(e)
		}
		return m
	}
	grant := mint(apitoken.AgentOperations)
	exportToken, planToken := mint(apitoken.FleetConfigExport), mint(apitoken.FleetConfigPlan)
	expiredToken := mint(apitoken.FleetConfigExport)
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE api_tokens SET created_at=clock_timestamp()-interval '2 hours',expires_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, expiredToken.Token.ID); err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	var authorSource strings.Builder
	for i := 0; i < 100; i++ {
		authorSource.WriteString("brew \"tool" + strconv.Itoa(i) + "\"\n")
	}
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO brewfiles(id,name,source,source_digest,authoritative,created_by_user_id,created_at,updated_at) VALUES($1,'Base',$2,$3,false,$4,now(),now())`, id, []byte(authorSource.String()), make([]byte, 32), session.UserID); err != nil {
		t.Fatal(err)
	}
	service, err := fleetconfig.NewService(h.ApplicationPool(), fleetconfig.Limits{MaximumTargets: 100})
	if err != nil {
		t.Fatal(err)
	}
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "fleet-test",
		Ready:          fleetHTTPReady{},
		FleetConfig:    &FleetConfigRoutesConfig{Tokens: tokens, Service: service, Sessions: ownerWaveTwoSessionsStub{session: session}, ExpectedOrigin: "https://console.example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"sourceRevision":"0123456789abcdef0123456789abcdef01234567","scope":{"mode":"complete"}}`)
	send := func(route, secret string, raw []byte, mutate func(*http.Request)) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "https://console.example.test/api/v1/fleet-config/"+route, bytes.NewReader(raw))
		request.Header.Set("Content-Type", "application/json")
		if secret != "" {
			request.Header.Set("Authorization", "Bearer "+secret)
		}
		if mutate != nil {
			mutate(request)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cacheable response")
		}
		return response
	}
	witness := func() string {
		// Only separate token-use writes differ. Include the token scopes here.
		return h.PublicTableWitness(ctx, t, "", "api_tokens", "api_token_audit_events")
	}
	before := witness()
	response := send("export", exportToken.Secret, body, nil)
	if response.Code != 200 {
		t.Fatalf("export=%d %s", response.Code, response.Body.String())
	}
	var exported fleetconfig.ExportResponse
	if json.Unmarshal(response.Body.Bytes(), &exported) != nil || len(exported.Files) != 1 {
		t.Fatalf("bad export %s", response.Body.String())
	}
	if len(exported.Files[0].ContentBase64) <= 4096 {
		t.Fatal("fixture did not exercise a large base64 transport value")
	}
	input, _ := json.Marshal(fleetconfig.PlanRequest{Root: exported.Root, Files: exported.Files})
	response = send("plan", planToken.Secret, input, nil)
	var plan fleetconfig.Plan
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &plan) != nil || len(plan.Entries) != 1 || plan.Entries[0].Action != "noop" || !bytes.Equal(plan.Entries[0].Before, plan.Entries[0].After) {
		t.Fatalf("plan=%d %s", response.Code, response.Body.String())
	}
	if before != witness() {
		t.Fatal("read-only HTTP changed domain/audit state")
	}
	var uses int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM api_token_audit_events WHERE operation='use'`).Scan(&uses); err != nil || uses != 2 {
		t.Fatalf("durable uses=%d %v", uses, err)
	}
	for _, tc := range []struct {
		name, route, secret string
		body                []byte
		mutate              func(*http.Request)
		status              int
		code                string
	}{
		{name: "missing", route: "export", body: body, status: 401, code: "unauthorized"},
		{name: "expired", route: "export", secret: expiredToken.Secret, body: body, status: 401, code: "unauthorized"},
		{name: "malformed bearer", route: "export", secret: exportToken.Secret, body: body, mutate: func(r *http.Request) { r.Header.Set("Authorization", "bearer rejected") }, status: 401, code: "unauthorized"},
		{name: "wrong export scope", route: "export", secret: planToken.Secret, body: body, status: 403, code: "forbidden"},
		{name: "wrong plan scope", route: "plan", secret: exportToken.Secret, body: input, status: 403, code: "forbidden"},
		{name: "ambiguous", route: "export", secret: exportToken.Secret, body: body, mutate: func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: "invalid"}) // #nosec G124 -- a request cookie; attributes are not sent.
		}, status: 400, code: "ambiguous-authentication"},
		{name: "content type", route: "export", secret: exportToken.Secret, body: body, mutate: func(r *http.Request) { r.Header.Set("Content-Type", "application/json; charset=utf-8") }, status: 400, code: "invalid-request"},
		{name: "idempotency", route: "export", secret: exportToken.Secret, body: body, mutate: func(r *http.Request) { r.Header.Set("Idempotency-Key", "never-persist") }, status: 400, code: "invalid-request"},
		{name: "oversize plan after authentication", route: "plan", secret: planToken.Secret, body: bytes.Repeat([]byte(" "), int(fleetRouteBounds.TransportBytes)+1), status: 400, code: "invalid-request"}, // #nosec G115 -- limits authorities reject values at or above MaxInt64.
		{name: "duplicate JSON", route: "export", secret: exportToken.Secret, body: []byte(`{"sourceRevision":"x","sourceRevision":"y","scope":{"mode":"complete"}}`), status: 400, code: "invalid-request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := send(tc.route, tc.secret, tc.body, tc.mutate)
			if r.Code != tc.status || !strings.Contains(r.Body.String(), `"error":"`+tc.code+`"`) {
				t.Fatalf("%d %s", r.Code, r.Body.String())
			}
			if !strings.Contains(r.Body.String(), `"requestId":`) {
				t.Fatal("missing correlation")
			}
		})
	}
	// The server-side current role, not the browser session projection, owns
	// refusal.
	for role, want := range map[string]int{"admin": 200, "operator": 403, "auditor": 403} {
		if _, err = h.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET role=$2 WHERE user_id=$1`, session.UserID, role); err != nil {
			t.Fatal(err)
		}
		r := send("export", "", body, func(r *http.Request) {
			addOwnerWaveTwoCredentials(r)
			r.Header.Set("Origin", "https://console.example.test")
		})
		if r.Code != want {
			t.Fatalf("browser %s=%d %s", role, r.Code, r.Body.String())
		}
	}
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET role='owner' WHERE user_id=$1`, session.UserID); err != nil {
		t.Fatal(err)
	}
	// Real default 60/minute token window, including the first successful export
	// and the authenticated duplicate-JSON refusal above: the body is decoded only
	// after the token is authorized, so a refused body now consumes a unit.
	for i := 2; i < 60; i++ {
		r := send("export", exportToken.Secret, body, nil)
		if r.Code != 200 {
			t.Fatalf("request %d=%d %s", i+1, r.Code, r.Body.String())
		}
	}
	response = send("export", exportToken.Secret, body, nil)
	retry, e := strconv.Atoi(response.Header().Get("Retry-After"))
	if response.Code != 429 || e != nil || retry < 1 {
		t.Fatalf("limit=%d retry=%q", response.Code, response.Header().Get("Retry-After"))
	}
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE api_tokens SET rate_window_started_at=clock_timestamp()-interval '2 minutes' WHERE id=$1`, exportToken.Token.ID); err != nil {
		t.Fatal(err)
	}
	if response = send("export", exportToken.Secret, body, nil); response.Code != 200 {
		t.Fatalf("reset=%d %s", response.Code, response.Body.String())
	}
	if err = tokens.Revoke(ctx, session, exportToken.Token.ID); err != nil {
		t.Fatal(err)
	}
	if response = send("export", exportToken.Secret, body, nil); response.Code != 401 {
		t.Fatalf("revoked=%d", response.Code)
	}
	before = witness()
	for _, op := range []struct {
		route string
		raw   []byte
	}{{"export", body}, {"plan", input}} {
		if got := send(op.route, grant.Secret, op.raw, nil); got.Code != 200 {
			t.Fatalf("delegated %s status=%d", op.route, got.Code)
		}
	}
	if before != witness() {
		t.Fatal("delegated export or plan mutated fleet state")
	}
	var admitted int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(DISTINCT request_operation) FROM api_token_audit_events WHERE operation='use' AND actor_token_id=$1 AND actor_user_id=$2 AND request_operation IN ('POST /api/v1/fleet-config/export','POST /api/v1/fleet-config/plan')`, grant.Token.ID, session.UserID).Scan(&admitted); err != nil || admitted != 2 {
		t.Fatalf("distinct attributed fleet reads=%d error=%v", admitted, err)
	}
	if err := tokens.Revoke(ctx, session, grant.Token.ID); err != nil {
		t.Fatal(err)
	}
	if got := send("plan", grant.Secret, input, nil); got.Code != 401 {
		t.Fatalf("revoked plan status %d", got.Code)
	}
}

type fleetHTTPReady struct{}

func (fleetHTTPReady) Ready(context.Context) error { return nil }
