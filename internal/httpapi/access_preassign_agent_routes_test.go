package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	strictjson "encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/accessread"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customrole"
	"github.com/m7kni/brewmdm-control-plane/internal/policyread"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type accessPreassignAgentService struct {
	accessLifecycleStub
	got     []auth.Session
	request []access.PreassignRequest
}

func (service *accessPreassignAgentService) Preassign(_ context.Context, session auth.Session, request access.PreassignRequest) (access.PreassignResult, error) {
	service.got = append(service.got, session)
	service.request = append(service.request, request)
	return access.PreassignResult{UserID: "44444444-4444-4444-8444-444444444444", Role: request.Role, Created: true}, nil
}

type accessPreassignAgentAuthority struct {
	issuer    string
	operation *string
	err       error
}

func (authority accessPreassignAgentAuthority) AdmitAgent(_ context.Context, _, operation string) (apitoken.Actor, error) {
	*authority.operation = operation
	if authority.err != nil {
		return apitoken.Actor{}, authority.err
	}
	return apitoken.Actor{UseID: uuid.New(), TokenID: uuid.NewString(), Scope: apitoken.AgentOperations, MintedByUserID: authority.issuer}, nil
}

// POST /api/v1/access/users with a real bearer (#3336): the agent presentation
// reaches the handler with the issuing Owner's identity and the access.mutate
// grant, with no browser session, CSRF cookie or Origin, and a refused
// presentation never reaches the service.
func TestAccessPreassignAdmitsAnAgentBearerWithoutBrowserState(t *testing.T) {
	const issuer = "22222222-2222-4222-8222-222222222222"
	var operation string
	service := &accessPreassignAgentService{}
	inner := chi.NewRouter()
	if err := MountAccessLifecycleRoutes(inner, &AccessLifecycleRoutesConfig{
		Sessions:       ownerWaveTwoSessionsStub{session: auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: issuer, Scope: auth.GeneralSession}},
		Service:        service,
		ExpectedOrigin: "https://control.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	serve := func(authority agentAuthority, edit func(*http.Request)) *httptest.ResponseRecorder {
		router := chi.NewRouter()
		router.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r.WithContext(contextWithAgentAuthority(r.Context(), authority)))
			})
		})
		router.Mount("/", inner)
		request := httptest.NewRequest(http.MethodPost, "/api/v1/access/users", strings.NewReader(`{"scope":{"kind":"fleet"},"subject":"agent-subject","role":"auditor"}`))
		request.Header.Set("Authorization", "Bearer fixture-presentation")
		request.Header.Set("Content-Type", "application/json")
		if edit != nil {
			edit(request)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}

	response := serve(accessPreassignAgentAuthority{issuer: issuer, operation: &operation}, nil)
	if response.Code != http.StatusCreated || operation != "POST /api/v1/access/users" || len(service.got) != 1 {
		t.Fatalf("status=%d admitted=%q calls=%d body=%s", response.Code, operation, len(service.got), response.Body.String())
	}
	session := service.got[0]
	if session.UserID != issuer || session.ID != "" || session.Scope != "" || session.AgentGrant == nil || session.AgentGrant.Capability != authz.AccessMutate || session.ReadGrant != nil {
		t.Fatalf("handler session = %+v, want the issuer's agent grant for access.mutate", session)
	}
	if request := service.request[0]; request.Subject != "agent-subject" || request.Role != authz.Auditor {
		t.Fatalf("handler request = %+v", request)
	}

	for name, call := range map[string]struct {
		authority agentAuthority
		edit      func(*http.Request)
		want      int
	}{
		"refused credential": {accessPreassignAgentAuthority{issuer: issuer, operation: &operation, err: apitoken.ErrUnauthorized}, nil, http.StatusUnauthorized},
		"forbidden grant":    {accessPreassignAgentAuthority{issuer: issuer, operation: &operation, err: apitoken.ErrForbidden}, nil, http.StatusForbidden},
		"browser cookies": {accessPreassignAgentAuthority{issuer: issuer, operation: &operation}, func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: "x", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		}, http.StatusBadRequest},
		"browser origin": {accessPreassignAgentAuthority{issuer: issuer, operation: &operation}, func(r *http.Request) { r.Header.Set("Origin", "https://control.example.test") }, http.StatusBadRequest},
	} {
		before := len(service.got)
		if recorder := serve(call.authority, call.edit); recorder.Code != call.want || len(service.got) != before {
			t.Errorf("%s: status=%d calls=%d body=%s, want %d and no service call", name, recorder.Code, len(service.got)-before, recorder.Body.String(), call.want)
		}
	}
}

// TestAccessAndCustomRoleAgentBearerHTTPEndToEnd drives the real HTTP routes,
// route authority manifest, apitoken.Service, access.Service, customrole.Service
// and accessread.Service with real minted Owner agent bearers and browser
// sessions (#3336).
func TestAccessAndCustomRoleAgentBearerHTTPEndToEnd(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	pool := h.ApplicationPool()
	ownerID := uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id) INSERT INTO access_assignments(user_id,limited,role) SELECT id,false,'owner' FROM person`, ownerID); err != nil {
		t.Fatal(err)
	}
	ownerIdentity := testdb.EnsureIdentity(ctx, t, pool, ownerID)

	adminID := uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id) INSERT INTO access_assignments(user_id,limited,role) SELECT id,false,'admin' FROM person`, adminID); err != nil {
		t.Fatal(err)
	}
	adminIdentity := testdb.EnsureIdentity(ctx, t, pool, adminID)

	confirm := func(tx pgx.Tx, user, identity uuid.UUID, session auth.OIDCGeneralSessionV1) error {
		sessionID := uuid.MustParse(session.Session.ID)
		generation, now, err := auth.LockLiveIdentityProviderSessionTx(ctx, tx, user, sessionID, identity)
		if err != nil {
			return err
		}
		return auth.RecordIdentityProviderStepUpTx(ctx, tx, user, sessionID, identity, generation, now)
	}
	mintFreshSession := func(t *testing.T, user, identity uuid.UUID) auth.OIDCGeneralSessionV1 {
		t.Helper()
		var minted auth.OIDCGeneralSessionV1
		if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			var err error
			minted, err = auth.MintOIDCGeneralSessionV1(ctx, tx, user, identity, rand.Reader)
			if err != nil {
				return err
			}
			return confirm(tx, user, identity, minted)
		}); err != nil {
			t.Fatalf("mint OIDC session: %v", err)
		}
		return minted
	}
	ownerSession := mintFreshSession(t, ownerID, ownerIdentity)
	adminSession := mintFreshSession(t, adminID, adminIdentity)

	tokens, err := apitoken.NewServiceWithRateLimit(pool, apitoken.RateLimit{Requests: 1000, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	mintedAgent, err := tokens.Mint(ctx, ownerSession.Session, apitoken.MintInput{
		Name:      "access-e2e-agent",
		Scopes:    []apitoken.Scope{apitoken.AgentOperations},
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("mint agent credential: %v", err)
	}

	const origin = "https://control.example.test"
	sessions := auth.NewStore(pool, audit.NewPostgresAppender())
	accessSvc := access.NewService(pool, audit.NewPostgresAppender())
	customRoleSvc := customrole.NewService(pool, audit.NewPostgresAppender())
	accessReadSvc := accessread.NewService(pool, 50)
	policyReadSvc := policyread.NewService(pool, 10, 1<<20)

	router := chi.NewRouter()
	var registry routeAuthorityRegistry
	router.Use(routeAuthorityBoundary(router, &registry))
	router.Use(stepUpBoundary(true))
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(contextWithAgentAuthority(r.Context(), tokens)))
		})
	})
	if err := MountAccessLifecycleRoutes(router, &AccessLifecycleRoutesConfig{
		Sessions:       sessions,
		Service:        accessSvc,
		CustomRoles:    customRoleSvc,
		ExpectedOrigin: origin,
		oidcOnly:       true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := MountWaveFiveReadRoutes(router, WaveFiveReadRoutesConfig{
		Sessions:        sessions,
		Policy:          policyReadSvc,
		Access:          accessReadSvc,
		ExpectedOrigin:  origin,
		CursorUTF8Bytes: 4096,
		ResponseBytes:   1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	registry, err = compileRouteAuthority(router, routeAuthorityManifest)
	if err != nil {
		t.Fatalf("compileRouteAuthority: %v", err)
	}

	callAgent := func(method, path, body string, edit func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+mintedAgent.Secret)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if edit != nil {
			edit(req)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	callBrowser := func(session auth.OIDCGeneralSessionV1, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		csrf := base64.RawURLEncoding.EncodeToString(session.Credentials.CSRFToken)
		req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(session.Credentials.SessionToken), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		req.Header.Set("X-CSRF-Token", csrf)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		if method != http.MethodGet {
			req.Header.Set("Origin", origin)
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// 1. Custom roles CRUD over HTTP with real Owner agent bearer.
	createdRole := callAgent(http.MethodPost, "/api/v1/access/custom-roles", `{"name":"HTTP Agent Reader","capabilities":["fleet.read"]}`, nil)
	if createdRole.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/access/custom-roles = %d %s", createdRole.Code, createdRole.Body.String())
	}
	var roleVersion struct {
		ID       string `json:"id"`
		Revision int64  `json:"revision"`
	}
	if err := json.Unmarshal(createdRole.Body.Bytes(), &roleVersion); err != nil {
		t.Fatal(err)
	}
	retireTarget := callAgent(http.MethodPost, "/api/v1/access/custom-roles", `{"name":"Disposable Role","capabilities":["fleet.read"]}`, nil)
	if retireTarget.Code != http.StatusCreated {
		t.Fatalf("POST disposable role = %d %s", retireTarget.Code, retireTarget.Body.String())
	}
	var disposableVersion struct {
		ID       string `json:"id"`
		Revision int64  `json:"revision"`
	}
	if err := json.Unmarshal(retireTarget.Body.Bytes(), &disposableVersion); err != nil {
		t.Fatal(err)
	}
	if got := callAgent(http.MethodGet, "/api/v1/access/custom-roles", "", nil); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), roleVersion.ID) {
		t.Fatalf("GET /api/v1/access/custom-roles = %d %s", got.Code, got.Body.String())
	}
	revised := callAgent(http.MethodPost, "/api/v1/access/custom-roles/"+roleVersion.ID+"/revise", `{"name":"HTTP Agent Reader v2","capabilities":["fleet.read","audit.read"],"expectedRevision":1}`, nil)
	if revised.Code != http.StatusOK {
		t.Fatalf("POST revise = %d %s", revised.Code, revised.Body.String())
	}
	retired := callAgent(http.MethodPost, "/api/v1/access/custom-roles/"+disposableVersion.ID+"/retire", `{"expectedRevision":1}`, nil)
	if retired.Code != http.StatusOK {
		t.Fatalf("POST retire = %d %s", retired.Code, retired.Body.String())
	}

	// 2. GET /api/v1/access/roles marks assignableByMe=false for agent caller, true for Admin browser.
	agentRoles := callAgent(http.MethodGet, "/api/v1/access/roles", "", nil)
	if agentRoles.Code != http.StatusOK {
		t.Fatalf("agent GET /api/v1/access/roles = %d %s", agentRoles.Code, agentRoles.Body.String())
	}
	var roleList struct {
		Items []struct {
			ID             string `json:"id"`
			AssignableByMe bool   `json:"assignableByMe"`
		} `json:"items"`
	}
	if err := json.Unmarshal(agentRoles.Body.Bytes(), &roleList); err != nil || len(roleList.Items) != 1 || roleList.Items[0].ID != roleVersion.ID || roleList.Items[0].AssignableByMe {
		t.Fatalf("agent GET /api/v1/access/roles = %+v (err=%v), want assignableByMe=false", roleList, err)
	}
	adminRoles := callBrowser(adminSession, http.MethodGet, "/api/v1/access/roles", "")
	if adminRoles.Code != http.StatusOK {
		t.Fatalf("admin GET /api/v1/access/roles = %d %s", adminRoles.Code, adminRoles.Body.String())
	}
	if err := json.Unmarshal(adminRoles.Body.Bytes(), &roleList); err != nil || len(roleList.Items) != 1 || !roleList.Items[0].AssignableByMe {
		t.Fatalf("admin GET /api/v1/access/roles = %+v (err=%v), want assignableByMe=true", roleList, err)
	}
	if got := callBrowser(adminSession, http.MethodGet, "/api/v1/access/custom-roles", ""); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), roleVersion.ID) {
		t.Fatalf("admin GET /api/v1/access/custom-roles = %d, want 200 with the current version", got.Code)
	}

	t.Run("read-only Auditor sees no assignable roles", func(t *testing.T) {
		// The catalogue uses access.read, not one of the delegated bearer read
		// scopes. An Auditor browser session has access.read but not access.mutate.
		auditorID := uuid.New()
		if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id) INSERT INTO access_assignments(user_id,limited,role) SELECT id,false,'auditor' FROM person`, auditorID); err != nil {
			t.Fatal(err)
		}
		var identity uuid.UUID
		if err := h.AdminPool().QueryRow(ctx, `INSERT INTO oidc_identities (connection_id, issuer, subject, user_id)
SELECT id, issuer, $1, $2 FROM oidc_connections WHERE state='active' RETURNING id`, "auditor-subject-"+auditorID.String(), auditorID).Scan(&identity); err != nil {
			t.Fatal(err)
		}
		got := callBrowser(mintFreshSession(t, auditorID, identity), http.MethodGet, "/api/v1/access/roles", "")
		var listed struct {
			Items []struct {
				ID             string `json:"id"`
				AssignableByMe *bool  `json:"assignableByMe"`
			} `json:"items"`
		}
		if err := json.Unmarshal(got.Body.Bytes(), &listed); err != nil || got.Code != http.StatusOK || len(listed.Items) != 1 {
			t.Fatalf("Auditor role catalogue = %d, decode=%v, items=%d", got.Code, err, len(listed.Items))
		}
		if item := listed.Items[0]; item.ID != roleVersion.ID || item.AssignableByMe == nil || *item.AssignableByMe {
			t.Fatalf("Auditor role catalogue = %s, want role %s with explicit assignableByMe=false", got.Body.String(), roleVersion.ID)
		}
	})

	// 3. POST /api/v1/access/users with real minted agent bearer (preset & custom role) and resource attribution.
	preassigned := callAgent(http.MethodPost, "/api/v1/access/users", `{"scope":{"kind":"fleet"},"subject":"http-agent-user","role":"auditor"}`, nil)
	if preassigned.Code != http.StatusCreated {
		t.Fatalf("agent POST /api/v1/access/users = %d %s", preassigned.Code, preassigned.Body.String())
	}
	var assigned struct {
		UserID string `json:"userId"`
	}
	if err := json.Unmarshal(preassigned.Body.Bytes(), &assigned); err != nil {
		t.Fatal(err)
	}
	var effects int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_agent_resource_effects WHERE resource_id=$1`, assigned.UserID).Scan(&effects); err != nil || effects != 1 {
		t.Fatalf("preassigned agent resource effects = %d (%v), want 1", effects, err)
	}
	if got := callAgent(http.MethodPost, "/api/v1/access/users", `{"scope":{"kind":"fleet"},"subject":"http-agent-custom","customRoleId":"`+roleVersion.ID+`"}`, nil); got.Code != http.StatusCreated {
		t.Fatalf("agent POST /api/v1/access/users (custom) = %d %s", got.Code, got.Body.String())
	}

	// Use the version from the real People response, including for a scope-only edit.
	assignmentBody := func(user, choice string) string {
		t.Helper()
		response := callBrowser(ownerSession, http.MethodGet, "/api/v1/access/users", "")
		var page accessread.UserPage
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil {
			t.Fatalf("read assignments: %d", response.Code)
		}
		for _, person := range page.Items {
			if person.ID == user && len(person.Assignments) == 1 && person.Version != "" {
				return `{"expectedVersion":"` + person.Version + `","assignments":[{` + choice + `}]}`
			}
		}
		t.Fatal("missing assignment or version")
		return ""
	}
	agentPath := "/api/v1/access/users/" + assigned.UserID + "/assignments"
	for _, choice := range []string{`"customRoleId":"` + roleVersion.ID + `","scope":{"kind":"groups","deviceGroupIds":[]}`, `"customRoleId":"` + roleVersion.ID + `","scope":{"kind":"fleet"}`, `"role":"operator","scope":{"kind":"fleet"}`} {
		body := assignmentBody(assigned.UserID, choice)
		got := callAgent(http.MethodPut, agentPath, body, nil)
		if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"source":"local"`) {
			t.Fatalf("agent assignment = %d %s", got.Code, got.Body)
		}
		if stale := callAgent(http.MethodPut, agentPath, body, nil); stale.Code != http.StatusConflict {
			t.Fatalf("stale assignment = %d", stale.Code)
		}
	}

	// Admin can grant another Admin but cannot promote a peer to Owner.
	adminPre := callBrowser(adminSession, http.MethodPost, "/api/v1/access/users", `{"scope":{"kind":"fleet"},"subject":"admin-http-op","role":"operator"}`)
	if adminPre.Code != http.StatusCreated {
		t.Fatalf("admin POST operator = %d %s", adminPre.Code, adminPre.Body.String())
	}
	var adminTarget struct {
		UserID string `json:"userId"`
	}
	if err := json.Unmarshal(adminPre.Body.Bytes(), &adminTarget); err != nil {
		t.Fatal(err)
	}
	if got := callBrowser(adminSession, http.MethodPost, "/api/v1/access/users", `{"scope":{"kind":"fleet"},"subject":"admin-http-elev","role":"admin"}`); got.Code != http.StatusCreated {
		t.Fatalf("admin POST admin = %d, want 201", got.Code)
	}
	adminPath := "/api/v1/access/users/" + adminTarget.UserID + "/assignments"
	for _, tc := range []struct {
		choice string
		status int
	}{{`"customRoleId":"` + roleVersion.ID + `"`, 200}, {`"role":"auditor"`, 200}, {`"role":"admin"`, 200}, {`"role":"owner"`, 403}} {
		if got := callBrowser(adminSession, http.MethodPut, adminPath, assignmentBody(adminTarget.UserID, tc.choice+`,"scope":{"kind":"fleet"}`)); got.Code != tc.status {
			t.Fatalf("admin assignment = %d %s, want %d", got.Code, got.Body, tc.status)
		}
	}

	t.Run("Admin credential uses its issuer's ceiling across all assignments", func(t *testing.T) {
		credential, err := tokens.Mint(ctx, adminSession.Session, apitoken.MintInput{Name: "admin-access", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		asAdmin := func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+credential.Secret) }
		if got := callAgent(http.MethodGet, "/api/v1/access/custom-roles", "", asAdmin); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), roleVersion.ID) {
			t.Fatalf("Admin credential custom roles = %d", got.Code)
		}
		for _, tc := range []struct {
			choice string
			status int
		}{
			{`"role":"operator","scope":{"kind":"fleet"}},{"role":"owner","scope":{"kind":"fleet"}`, http.StatusForbidden},
			{`"role":"admin","scope":{"kind":"groups","deviceGroupIds":[]}`, http.StatusBadRequest},
		} {
			if got := callAgent(http.MethodPut, adminPath, assignmentBody(adminTarget.UserID, tc.choice), asAdmin); got.Code != tc.status {
				t.Fatalf("Admin credential assignment = %d, want %d", got.Code, tc.status)
			}
		}
	})

	t.Run("only an assignable role can require confirming the Admin session", func(t *testing.T) {
		// All grantable capabilities are in the Admin preset today. Model a
		// stored role from an incompatible schema to exercise the HTTP refusal
		// without widening the real role catalogue or the Admin preset.
		outside := callAgent(http.MethodPost, "/api/v1/access/custom-roles", `{"name":"Unsupported Definition","capabilities":["fleet.read"]}`, nil)
		var outsideRole struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(outside.Body.Bytes(), &outsideRole); err != nil || outside.Code != http.StatusCreated || outsideRole.ID == "" {
			t.Fatalf("create role fixture = %d, decode=%v", outside.Code, err)
		}
		if _, err := h.AdminPool().Exec(ctx, `ALTER TABLE custom_role_capabilities DROP CONSTRAINT custom_role_capabilities_capability_check`); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1,$2)`, outsideRole.ID, authz.DeviceRevoke); err != nil {
			t.Fatal(err)
		}
		listed := callBrowser(adminSession, http.MethodGet, "/api/v1/access/roles", "")
		if err := json.Unmarshal(listed.Body.Bytes(), &roleList); err != nil || listed.Code != http.StatusOK || len(roleList.Items) != 2 {
			t.Fatalf("Admin role picker = %d, decode=%v, items=%+v", listed.Code, err, roleList.Items)
		}
		for _, item := range roleList.Items {
			if item.AssignableByMe != (item.ID == roleVersion.ID) {
				t.Errorf("role %s assignableByMe = %t", item.ID, item.AssignableByMe)
			}
		}
		refused := func(t *testing.T, method, path, body string, status int, code string) {
			t.Helper()
			response := callBrowser(adminSession, method, path, body)
			var refusal struct {
				Code string `json:"error"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &refusal); err != nil || response.Code != status || refusal.Code != code {
				t.Errorf("status/code = %d/%s (decode %v), want %d/%s", response.Code, refusal.Code, err, status, code)
			}
		}
		const assignPath = "/api/v1/access/users"
		const assignBody = `{"scope":{"kind":"fleet"},"subject":"unconfirmed-http-user","customRoleId":"%s"}`
		refused(t, http.MethodPost, assignPath, fmt.Sprintf(assignBody, outsideRole.ID), http.StatusForbidden, "forbidden")
		if _, err := pool.Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, adminSession.Session.ID); err != nil {
			t.Fatal(err)
		}
		for _, route := range []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodPost, assignPath, assignBody},
			{http.MethodPut, adminPath, assignmentBody(adminTarget.UserID, `"customRoleId":"%s","scope":{"kind":"fleet"}`)},
		} {
			t.Run(route.method, func(t *testing.T) {
				for _, tc := range []struct {
					id     string
					status int
					code   string
				}{
					{roleVersion.ID, http.StatusForbidden, stepUpRequiredCode},
					{outsideRole.ID, http.StatusForbidden, "forbidden"},
					{disposableVersion.ID, http.StatusBadRequest, "invalid-request"},
				} {
					refused(t, route.method, route.path, fmt.Sprintf(route.body, tc.id), tc.status, tc.code)
				}
			})
		}
		var bound, unchanged, auditCount int
		if err := pool.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM oidc_identities WHERE subject='unconfirmed-http-user'),
			(SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role='admin' AND custom_role_id IS NULL),
			(SELECT count(*) FROM audit_events WHERE actor_user_id=$2 AND event_type IN ($3,$4))`, adminTarget.UserID, adminID, audit.UserPreassigned, audit.UserRoleChanged).Scan(&bound, &unchanged, &auditCount); err != nil || bound != 0 || unchanged != 1 || auditCount != 5 {
			t.Fatalf("refused assignments changed state or audit: bound=%d unchanged=%d audit=%d err=%v", bound, unchanged, auditCount, err)
		}
		if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return confirm(tx, adminID, adminIdentity, adminSession)
		}); err != nil {
			t.Fatalf("confirm the existing Admin session: %v", err)
		}
		retry := callBrowser(adminSession, http.MethodPost, assignPath, fmt.Sprintf(assignBody, roleVersion.ID))
		var created struct {
			UserID       string `json:"userId"`
			CustomRoleID string `json:"customRoleId"`
		}
		if err := json.Unmarshal(retry.Body.Bytes(), &created); err != nil || retry.Code != http.StatusCreated || created.CustomRoleID != roleVersion.ID {
			t.Fatalf("retry with the same confirmed session = %d, assignment=%+v, decode=%v", retry.Code, created, err)
		}
		var assignedAndAudited bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM users u JOIN access_assignments x ON x.user_id=u.id JOIN oidc_identities i ON i.user_id=u.id
			JOIN audit_events a ON a.subject_id=u.id
			WHERE u.id=$1 AND x.role='custom' AND x.custom_role_id=$2 AND x.role_source='local'
			AND i.subject='unconfirmed-http-user' AND a.event_type=$3 AND a.actor_user_id=$4
			AND a.data=jsonb_build_object('customRoleId',$2::text))`, created.UserID, roleVersion.ID, audit.UserPreassigned, adminID).Scan(&assignedAndAudited); err != nil || !assignedAndAudited {
			t.Fatalf("confirmed assignment and its audit were not committed: %v", err)
		}
	})

	t.Run("expired bearer cannot preassign or write audit", func(t *testing.T) {
		minted, err := tokens.Mint(ctx, ownerSession.Session, apitoken.MintInput{
			Name:      "access-e2e-expired-agent",
			Scopes:    []apitoken.Scope{apitoken.AgentOperations},
			ExpiresAt: time.Now().UTC().Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("mint credential for expiry fixture: %v", err)
		}
		// Backdate both timestamps to preserve the lifetime constraint without
		// waiting for expiry or touching the bearer used by the other cases.
		tag, err := pool.Exec(ctx, `UPDATE api_tokens SET created_at=clock_timestamp()-interval '2 hours',
expires_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, minted.Token.ID)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("expire credential fixture: rows=%d, err=%v", tag.RowsAffected(), err)
		}

		const subject = "expired-http-agent"
		type assignmentState struct{ users, bindings, assignmentAudits, tokenUseAudits int }
		state := func() assignmentState {
			t.Helper()
			var s assignmentState
			if err := pool.QueryRow(ctx, `SELECT
(SELECT count(*) FROM users),
(SELECT count(*) FROM oidc_identities WHERE subject=$1),
(SELECT count(*) FROM audit_events WHERE event_type=$2),
(SELECT count(*) FROM api_token_audit_events WHERE subject_token_id=$3 AND operation='use')`, subject, audit.UserPreassigned, minted.Token.ID).
				Scan(&s.users, &s.bindings, &s.assignmentAudits, &s.tokenUseAudits); err != nil {
				t.Fatalf("read preassignment and audit state: %v", err)
			}
			return s
		}
		before := state()
		got := callAgent(http.MethodPost, "/api/v1/access/users", `{"scope":{"kind":"fleet"},"subject":"`+subject+`","role":"auditor"}`, func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+minted.Secret)
		})
		if got.Code != http.StatusUnauthorized {
			t.Error("expired bearer response must be HTTP 401")
		}
		var refusal struct {
			Code      string `json:"error"`
			Cause     string `json:"cause"`
			Retryable *bool  `json:"retryable"`
			RequestID string `json:"requestId"`
		}
		if strictjson.Unmarshal(got.Body.Bytes(), &refusal, strictjson.RejectUnknownMembers(true)) != nil {
			t.Error("expired bearer response must be a closed JSON object")
		} else {
			if refusal.Code != "unauthorized" || refusal.Cause != "Authentication is required." || refusal.Retryable == nil || *refusal.Retryable {
				t.Error("expired bearer response must carry the public non-retryable authentication error")
			}
			if ids := got.Header().Values("X-Request-ID"); refusal.RequestID == "" || len(ids) != 1 || ids[0] != refusal.RequestID {
				t.Error("expired bearer response must bind requestId to X-Request-ID")
			}
		}
		if values := got.Header().Values("Cache-Control"); len(values) != 1 || values[0] != "no-store" {
			t.Error("expired bearer response must not be cached")
		}
		if after := state(); after != before {
			t.Fatalf("expired bearer changed preassignment or audit state: before=%+v after=%+v", before, after)
		}
	})

	// 6. Browser state with bearer is 400; revoked bearer is 401.
	if got := callAgent(http.MethodPost, "/api/v1/access/users", `{"scope":{"kind":"fleet"},"subject":"x","role":"auditor"}`, func(r *http.Request) {
		r.Header.Set("Origin", origin)
	}); got.Code != http.StatusBadRequest {
		t.Fatalf("agent bearer with Origin = %d, want 400", got.Code)
	}
	if _, err := pool.Exec(ctx, `UPDATE api_tokens SET revoked_at=clock_timestamp(), revoked_by_user_id=created_by_user_id WHERE id=$1`, mintedAgent.Token.ID); err != nil {
		t.Fatal(err)
	}
	if got := callAgent(http.MethodPost, "/api/v1/access/users", `{"scope":{"kind":"fleet"},"subject":"revoked","role":"auditor"}`, nil); got.Code != http.StatusUnauthorized {
		t.Fatalf("revoked bearer POST /api/v1/access/users = %d, want 401", got.Code)
	}
}
