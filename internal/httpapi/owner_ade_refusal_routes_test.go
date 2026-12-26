package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderefusal"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestOwnerADEMinimumRefusals(t *testing.T) {
	t.Parallel()
	const path = "/api/v1/mdm/ade/minimum-os-refusals"
	const origin = "https://console.example.test"
	const configuredMinimum = "28.3"
	pool := startLedgerSchemaHarness(t).ApplicationPool()
	ctx := t.Context()
	userID, sessionID := uuid.New(), uuid.New()
	creds, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", creds.SessionToken)
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", creds.CSRFToken)
	exec := func(t *testing.T, sql string, args ...any) {
		t.Helper()
		if tag, err := pool.Exec(ctx, sql, args...); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("fixture write did not affect one row: %v", err)
		}
	}
	exec(t, `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, userID)
	var initialSeen, initialIdle time.Time
	if err := pool.QueryRow(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')
RETURNING last_seen_at,idle_expires_at`, sessionID, userID, token[:], csrf[:]).Scan(&initialSeen, &initialIdle); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, pool, sessionID)
	budget, err := machineinfo.OSVersionBudget()
	if err != nil {
		t.Fatal(err)
	}
	repository := aderefusal.New(pool, budget)
	withoutVersion, err := repository.Record(ctx, aderefusal.Input{Reason: aderefusal.OSVersionUnavailable, MinimumOS: "27.1"})
	if err != nil {
		t.Fatal(err)
	}
	update, err := repository.Record(ctx, aderefusal.Input{
		Reason: aderefusal.SoftwareUpdateRequired, MinimumOS: "27.1", ObservedOS: "26.5", TargetOS: "27.2", CatalogueSnapshotID: uuid.New(),
	})
	if err != nil {
		t.Fatal(err)
	}

	sessions := auth.NewStore(pool)
	service, err := aderefusal.NewReadService(repository, configuredMinimum)
	if err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	newRouter := func(t *testing.T, sessions OwnerEnrollmentSessions) http.Handler {
		t.Helper()
		router, err := NewRouter(RouterConfig{
			ReleaseVersion: "test", Ready: mdmProfileOpenAPIReadiness{},
			ADEMinimumRefusals: &OwnerADEMinimumRefusalRoutesConfig{
				Sessions: sessions, Service: service, ExpectedOrigin: origin, ResponseBytes: limits.ResponseBytes,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return router
	}
	router := newRouter(t, sessions)
	t.Run("OpenAPI publishes browser-only permission and the closed projection", func(t *testing.T) {
		type shape struct {
			Required             []string `json:"required"`
			AdditionalProperties *bool    `json:"additionalProperties"`
			Properties           map[string]struct {
				Items *struct {
					Required             []string                   `json:"required"`
					AdditionalProperties *bool                      `json:"additionalProperties"`
					Properties           map[string]json.RawMessage `json:"properties"`
				} `json:"items"`
			} `json:"properties"`
		}
		type operation struct {
			Security []map[string][]string `json:"security"`
		}
		type cookieScheme struct {
			Type string `json:"type"`
			In   string `json:"in"`
			Name string `json:"name"`
		}
		document := func(router http.Handler) (map[string]map[string]operation, map[string]shape, map[string]cookieScheme) {
			t.Helper()
			res := httptest.NewRecorder()
			router.ServeHTTP(res, httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/openapi.json", nil))
			var doc struct {
				Paths      map[string]map[string]operation `json:"paths"`
				Components struct {
					Schemas         map[string]shape        `json:"schemas"`
					SecuritySchemes map[string]cookieScheme `json:"securitySchemes"`
				} `json:"components"`
			}
			if err := json.Unmarshal(res.Body.Bytes(), &doc); res.Code != http.StatusOK || err != nil {
				t.Fatalf("OpenAPI = %d, decode error = %v", res.Code, err)
			}
			return doc.Paths, doc.Components.Schemas, doc.Components.SecuritySchemes
		}
		paths, schemas, schemes := document(router)
		published, ok := paths[path]["get"]
		want := []map[string][]string{{"BrowserSessionCookie": {}, "BrowserCSRFCookie": {}}}
		if !ok || len(paths[path]) != 1 || !reflect.DeepEqual(published.Security, want) {
			t.Fatalf("refusal route operation = %+v, want browser-only GET", paths[path])
		}
		for key, cookieName := range map[string]string{"BrowserSessionCookie": "__Host-brewmdm-session", "BrowserCSRFCookie": "__Host-brewmdm-csrf"} {
			expected := cookieScheme{Type: "apiKey", In: "cookie", Name: cookieName}
			if schemes[key] != expected {
				t.Errorf("OpenAPI security scheme %s = %v, want %v", key, schemes[key], expected)
			}
		}
		schema := schemas["ADEMinimumOSRefusals"]
		items := schema.Properties["refusals"].Items
		if schema.AdditionalProperties == nil || *schema.AdditionalProperties || len(schema.Properties) != 2 ||
			!reflect.DeepEqual(schema.Required, []string{"configuredMinimumOS", "refusals"}) ||
			items == nil || items.AdditionalProperties == nil || *items.AdditionalProperties || len(items.Properties) != 5 ||
			!reflect.DeepEqual(items.Required, []string{"reason", "receivedAt", "minimumOS", "observedOS", "targetOS"}) {
			t.Fatal("served OpenAPI does not have the exact closed refusal projection")
		}
		disabled, err := NewRouter(RouterConfig{ReleaseVersion: "test", Ready: mdmProfileOpenAPIReadiness{}})
		if err != nil {
			t.Fatal(err)
		}
		paths, schemas, _ = document(disabled)
		if _, ok := paths[path]; ok {
			t.Fatalf("disabled router publishes %s", path)
		}
		if _, ok := schemas["ADEMinimumOSRefusals"]; ok {
			t.Fatal("disabled router publishes refusal schema")
		}
	})
	issued := httptest.NewRecorder()
	setSessionCookies(issued, creds, initialIdle, time.Hour)
	cookieResponse := issued.Result()
	cookies := cookieResponse.Cookies()
	if err := cookieResponse.Body.Close(); err != nil {
		t.Fatal(err)
	}
	get := func(router http.Handler, change func(*http.Request)) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		csrfValue := base64.RawURLEncoding.EncodeToString(creds.CSRFToken)
		req.Header.Set("X-CSRF-Token", csrfValue)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Origin", origin)
		if change != nil {
			change(req)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	assertJSON := func(t *testing.T, w *httptest.ResponseRecorder, wantJSON string) {
		t.Helper()
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want %d: %s", path, w.Code, http.StatusOK, w.Body)
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
			t.Fatal("refusal read did not return uncacheable JSON")
		}
		var got, want any
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(wantJSON), &want); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("unexpected refusal projection (including extra or missing keys):\ngot  %s\nwant %s", w.Body, wantJSON)
		}
	}
	want := fmt.Sprintf(`{"configuredMinimumOS":"28.3","refusals":[
{"reason":"os-version-unavailable","receivedAt":%q,"minimumOS":"27.1","observedOS":null,"targetOS":null},
{"reason":"software-update-required","receivedAt":%q,"minimumOS":"27.1","observedOS":"26.5","targetOS":"27.2"}]}`,
		withoutVersion.ReceivedAt.UTC().Format(time.RFC3339Nano), update.ReceivedAt.UTC().Format(time.RFC3339Nano))
	assertJSON(t, get(router, nil), want)

	var seen, idle time.Time
	if err := pool.QueryRow(ctx, `SELECT last_seen_at,idle_expires_at FROM sessions WHERE id=$1`, sessionID).Scan(&seen, &idle); err != nil {
		t.Fatal(err)
	}
	if !seen.Equal(initialSeen) || !idle.Equal(initialIdle) {
		t.Fatal("refusal read renewed the browser session")
	}

	for _, tc := range []struct {
		name   string
		change func(*http.Request)
		status int
	}{
		{"no cookies", func(r *http.Request) { r.Header.Del("Cookie") }, http.StatusUnauthorized},
		{"missing CSRF header", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, http.StatusUnauthorized},
		{"mismatched CSRF", func(r *http.Request) {
			r.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(creds.SessionToken))
		}, http.StatusUnauthorized},
		{"cross-origin", func(r *http.Request) { r.Header.Set("Origin", "https://other.example.test") }, http.StatusBadRequest},
		{"cross-site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, http.StatusBadRequest},
		{"bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer synthetic") }, http.StatusBadRequest},
		{"query", func(r *http.Request) { r.URL.RawQuery = "reason=software-update-required" }, http.StatusBadRequest},
		{"mutation", func(r *http.Request) { r.Method = http.MethodPost }, http.StatusMethodNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if w := get(router, tc.change); w.Code != tc.status {
				t.Fatalf("status = %d, want %d", w.Code, tc.status)
			}
		})
	}

	// The preset Auditor retains FleetRead. A valid persisted custom role can
	// omit it while keeping the same live general browser session.
	exec(t, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, userID)
	assertJSON(t, get(router, func(r *http.Request) { r.Header.Del("Origin") }), want)
	t.Run("general custom role without fleet authority", func(t *testing.T) {
		roleID := uuid.New()
		exec(t, `INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at)
VALUES ($1, 'Refusal Test Role', 1, $2, clock_timestamp(), $2, clock_timestamp())`, roleID, userID)
		exec(t, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1, $2)`, roleID, authz.CatalogueRequestsRead)
		exec(t, `UPDATE access_assignments SET role='custom', custom_role_id=$2 WHERE user_id=$1`, userID, roleID)
		t.Cleanup(func() {
			exec(t, `UPDATE access_assignments SET role='auditor', custom_role_id=NULL WHERE user_id=$1`, userID)
		})
		if _, err := sessions.AuthorizeSession(ctx, creds.SessionToken, creds.CSRFToken, authz.GeneralSession); err != nil {
			t.Fatalf("live general custom-role session: %v", err)
		}
		if w := get(router, nil); w.Code != http.StatusForbidden {
			t.Fatalf("general session without fleet authority: status = %d, want 403", w.Code)
		}
	})
	for _, tc := range []struct{ name, change, reset string }{
		// The schema lets no recovery session name a provider identity.
		{"recovery scope has no fleet authority", `UPDATE sessions SET scope='recovery',oidc_identity_id=NULL WHERE id=$1`, `UPDATE sessions SET scope='general',oidc_identity_id=(SELECT id FROM oidc_identities WHERE user_id=sessions.user_id) WHERE id=$1`},
		{"revoked session has no fleet authority", `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, `UPDATE sessions SET revoked_at=NULL WHERE id=$1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Interleave an actual persisted authority change after browser
			// authentication and before the read transaction. The already
			// authenticated request must still fail the fresh FleetRead check.
			changing := newRouter(t, adeRefusalTestSessionAuthorizer(func(ctx context.Context, token, csrf []byte, scope authz.SessionScope) (auth.Session, error) {
				session, err := sessions.AuthorizeSession(ctx, token, csrf, scope)
				if err == nil {
					exec(t, tc.change, sessionID)
				}
				return session, err
			}))
			if w := get(changing, nil); w.Code != http.StatusForbidden {
				t.Fatalf("persisted authority changed after authentication: status = %d, want 403", w.Code)
			}
			if w := get(router, nil); w.Code != http.StatusUnauthorized {
				t.Fatalf("non-general or revoked session at ingress: status = %d, want 401", w.Code)
			}
			exec(t, tc.reset, sessionID)
		})
	}

	// Expired slots may still be physically present before the retention job.
	exec(t, `UPDATE mdm_ade_minimum_refusal_slots SET received_at='epoch' WHERE reason='os-version-unavailable'`)
	exec(t, `UPDATE mdm_ade_minimum_refusal_slots SET received_at='epoch' WHERE reason='software-update-required'`)
	assertJSON(t, get(router, nil), `{"configuredMinimumOS":"28.3","refusals":[]}`)
}

type adeRefusalTestSessionAuthorizer func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error)

func (f adeRefusalTestSessionAuthorizer) AuthorizeSession(ctx context.Context, token, csrf []byte, scope authz.SessionScope) (auth.Session, error) {
	return f(ctx, token, csrf, scope)
}
