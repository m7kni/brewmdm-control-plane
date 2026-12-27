package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

type httpNameFailAppender struct{ calls int }

func (a *httpNameFailAppender) Append(_ context.Context, _ audit.Transaction, _ audit.Entry) error {
	a.calls++
	return errors.New("forced append failure")
}

func TestNativeDisplayNameHTTPAuditBoundary(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startLedgerSchemaHarness(t)
	owner, target, session := uuid.NewString(), uuid.NewString(), uuid.NewString()
	token, csrf := []byte(strings.Repeat("t", 32)), []byte(strings.Repeat("c", 32))
	td := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), token...))
	cd := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), csrf...))
	for _, id := range []string{owner, target} {
		if _, err := h.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id) INSERT INTO access_assignments(user_id,limited,role) SELECT id,false,'owner' FROM person`, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, session, owner, td[:], cd[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), session)

	invoke := func(appender audit.Appender, body string, credentials bool) int {
		t.Helper()
		router := chi.NewRouter()
		if err := MountAccessLifecycleRoutes(router, &AccessLifecycleRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: access.NewService(h.ApplicationPool(), appender), ExpectedOrigin: "https://control.example.test"}); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPut, "/api/v1/access/users/"+target+"/display-name", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://control.example.test")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		if credentials {
			req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(token), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(csrf), Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- double-submit CSRF cookie must remain browser-readable.
			req.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(csrf))
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w.Code
	}
	if code := invoke(audit.NewPostgresAppender(), `{"displayName":"Persisted HTTP Human"}`, false); code != 401 {
		t.Errorf("anonymous code=%d", code)
	}
	if code := invoke(audit.NewPostgresAppender(), `{"displayName":"Persisted HTTP Human"}`, true); code != 204 {
		t.Fatalf("success code=%d", code)
	}
	var count int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='user.display-name.changed' AND actor_user_id=$1 AND subject_id=$2 AND actor_device_id IS NULL AND data='{"mutation":"set"}'`, owner, target).Scan(&count); err != nil || count != 1 {
		t.Errorf("success event count=%d err=%v", count, err)
	}
	// A console-typed name carrying an invisible or bidirectional format
	// character is refused with the same bare 400 as any other invalid name, and
	// the stored name stays as it was.
	for _, refused := range []string{`Eve\u200bX`, `Eve\u202eX`, `Eve\u2028X`, `\ufeffEve`, `Eve\u061c`, `Eve\u2060X`} {
		if code := invoke(audit.NewPostgresAppender(), `{"displayName":"`+refused+`"}`, true); code != 400 {
			t.Errorf("refused name %s: code=%d, want 400", refused, code)
		}
	}
	var keptName string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT display_name FROM users WHERE id=$1`, target).Scan(&keptName); err != nil || keptName != "Persisted HTTP Human" {
		t.Errorf("a refused name changed the stored name: %q err=%v", keptName, err)
	}
	a := &httpNameFailAppender{}
	if code := invoke(a, `{"displayName":null}`, true); code != 503 {
		t.Errorf("append failure code=%d", code)
	}
	var name string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT display_name FROM users WHERE id=$1`, target).Scan(&name); err != nil || name != "Persisted HTTP Human" || a.calls != 1 {
		t.Errorf("rollback name=%q calls=%d err=%v", name, a.calls, err)
	}
}

type accessLifecycleStub struct {
	AccessLifecycleService
	mutate func(context.Context, auth.Session, string, string) error
}

func (stub accessLifecycleStub) ChangeLifecycle(ctx context.Context, session auth.Session, userID, action string) error {
	return stub.mutate(ctx, session, userID, action)
}

func TestAccessLifecycleRoutePassesOnlyClosedAuthenticatedMutation(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	called := false
	router := chi.NewRouter()
	err := MountAccessLifecycleRoutes(router, &AccessLifecycleRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: session},
		Service: accessLifecycleStub{mutate: func(_ context.Context, got auth.Session, userID, action string) error {
			called = true
			if got != session || userID != "33333333-3333-4333-8333-333333333333" || action != "disable" {
				t.Fatalf("mutation = session %#v user=%q action=%q", got, userID, action)
			}
			return nil
		}},
		ExpectedOrigin: "https://control.example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/access/users/33333333-3333-4333-8333-333333333333/lifecycle", strings.NewReader(`{"action":"disable"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://control.example.test")
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || !called {
		t.Fatalf("response = %d %q called=%v", response.Code, response.Body.String(), called)
	}
}

func TestAccessLifecycleRouteRejectsOpenMutationGrammar(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	err := MountAccessLifecycleRoutes(router, &AccessLifecycleRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}},
		Service: accessLifecycleStub{mutate: func(context.Context, auth.Session, string, string) error {
			t.Fatal("invalid body reached lifecycle service")
			return nil
		}},
		ExpectedOrigin: "https://control.example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"action":"change-role"}`,
		`{"action":"disable","role":"auditor"}`,
		`{"action":"unknown"}`,
		`{"action":"remove","reason":"free text"}`,
		`{"action":"disable","action":"remove"}`,
		`{"action":"change-role","customRoleId":"44444444-4444-4444-8444-444444444444"}`,
	} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/access/users/33333333-3333-4333-8333-333333333333/lifecycle", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", "https://control.example.test")
		addOwnerWaveTwoCredentials(request)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("body %s response = %d %q", body, response.Code, response.Body.String())
		}
	}
}

type accessCustomRoleStub struct {
	accessLifecycleStub
	change func(auth.Session, string, access.AssignmentSet)
}

func (stub accessCustomRoleStub) SetAssignments(_ context.Context, session auth.Session, userID string, body access.AssignmentSet) (access.AssignmentProjection, error) {
	stub.change(session, userID, body)
	return access.AssignmentProjection{Version: strings.Repeat("b", 64), Assignments: []access.Assignment{{ID: userID, RoleChoice: body.Assignments[0]}}}, nil
}

func TestAccessLifecycleRouteChangesAnExistingPersonToACustomRole(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	const userID, roleID = "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444"
	calls := 0
	router := chi.NewRouter()
	err := MountAccessLifecycleRoutes(router, &AccessLifecycleRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: session},
		Service: accessCustomRoleStub{
			change: func(got auth.Session, gotUser string, body access.AssignmentSet) {
				calls++
				if got != session || gotUser != userID || body.ExpectedVersion != strings.Repeat("a", 64) || len(body.Assignments) != 1 || body.Assignments[0].CustomRoleID != roleID || body.Assignments[0].Scope.DeviceGroupIDs == nil {
					t.Fatalf("custom assignment = user %q %+v", gotUser, body)
				}
			},
		},
		ExpectedOrigin: "https://control.example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	send := func(body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPut, "/api/v1/access/users/"+userID+"/assignments", strings.NewReader(`{"expectedVersion":"`+strings.Repeat("a", 64)+`","assignments":[`+body+`]}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", "https://control.example.test")
		addOwnerWaveTwoCredentials(request)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	if response := send(`{"scope":{"kind":"groups","deviceGroupIds":[]},"customRoleId":"` + roleID + `"}`); response.Code != http.StatusOK || calls != 1 || !strings.Contains(response.Body.String(), `"deviceGroupIds":[]`) {
		t.Fatalf("custom role change response = %d %q calls=%d", response.Code, response.Body.String(), calls)
	}
	for _, body := range []string{
		`{"scope":{"kind":"fleet"},"role":"auditor","customRoleId":"` + roleID + `"}`,
		`{"scope":{"kind":"fleet"},"action":"disable","customRoleId":"` + roleID + `"}`,
		`{"scope":{"kind":"fleet"},"customRoleId":"not-a-role"}`,
		`{"scope":{"kind":"fleet"},"customRoleId":""}`,
		`{"scope":{"kind":"fleet"},"customRoleId":null}`,
		`{"role":"auditor"}`, `{"role":"auditor","scope":{"kind":"groups"}}`,
		`{"role":"auditor","scope":{"kind":"fleet","deviceGroupIds":null}}`,
		`{"role":"auditor","scope":{"kind":"fleet","kind":"groups","deviceGroupIds":[]}}`,
		`{"role":"auditor","scope":{"kind":"groups","deviceGroupIds":["` + roleID + `","` + roleID + `"]}}`,
		``,
		`{"role":"auditor","scope":{"kind":"fleet"}},{"role":"auditor","scope":{"kind":"groups","deviceGroupIds":[]}}`,
		`{"customRoleId":"` + roleID + `","scope":{"kind":"fleet"}},{"customRoleId":"` + roleID + `","scope":{"kind":"groups","deviceGroupIds":[]}}`,
		`{"role":"auditor","scope":{"kind":"fleet"}},{"role":"operator","scope":{"kind":"groups"}}`,
	} {
		if response := send(body); response.Code != http.StatusBadRequest {
			t.Errorf("body %s response = %d %q", body, response.Code, response.Body.String())
		}
	}
	if calls != 1 {
		t.Fatalf("an invalid body reached the custom role change: calls=%d", calls)
	}
}

func TestAccessLifecycleOpenAPIIsClosed(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, true)
	addWaveFiveReadOpenAPI(document)
	addAccessLifecycleOpenAPI(document)
	paths := document["paths"].(map[string]any)
	operation := paths["/api/v1/access/users/{userId}/lifecycle"].(map[string]any)["post"].(map[string]any)
	responses := operation["responses"].(map[string]any)
	for _, status := range []string{"204", "400", "401", "403", "409", "503"} {
		if responses[status] == nil {
			t.Fatalf("lifecycle OpenAPI missing %s", status)
		}
	}
	body := operation["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if body["additionalProperties"] != false || len(body["properties"].(map[string]any)) != 1 {
		t.Fatalf("lifecycle schema: %v", body)
	}
	put := paths["/api/v1/access/users/{userId}/assignments"].(map[string]any)["put"].(map[string]any)
	schema := put["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	choices := schema["properties"].(map[string]any)["assignments"].(map[string]any)
	variants := choices["items"].(map[string]any)["oneOf"].([]any)
	custom := variants[1].(map[string]any)["properties"].(map[string]any)
	if choices["minItems"] != 1 || choices["maxItems"] != nil || choices["uniqueItems"] != true || len(variants) != 2 || len(custom) != 2 || custom["customRoleId"] == nil || custom["scope"] == nil {
		t.Fatalf("assignment schema: %v", schema)
	}
}
