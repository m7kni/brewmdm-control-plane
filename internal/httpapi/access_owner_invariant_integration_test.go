package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/accessread"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/policyread"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The last active Owner is shown as protected and stays an Owner, whoever asks.
// The count behind it is global, not of the filtered page, so a second Owner
// lifts the protection.
func TestAccessHTTPProtectsTheLastActiveOwner(t *testing.T) {
	ctx := context.Background()
	h := startLedgerSchemaHarness(t)
	signIn := func(role string) (auth.Session, auth.SessionCredentials) {
		t.Helper()
		user := uuid.New()
		if _, err := h.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id) INSERT INTO access_assignments(user_id,limited,role) SELECT id,false,$2 FROM person`, user, role); err != nil {
			t.Fatal(err)
		}
		identity := testdb.EnsureIdentity(ctx, t, h.ApplicationPool(), user)
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		minted, err := auth.MintOIDCGeneralSessionV1(ctx, tx, user, identity, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		// A sign-in opens no step-up window; confirm it, so a refusal below is
		// the Owner rule's and not the window's.
		if _, err := h.MigrationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, minted.Session.ID); err != nil {
			t.Fatal(err)
		}
		return minted.Session, minted.Credentials
	}
	owner, ownerLogin := signIn("owner")
	admin, adminLogin := signIn("admin")

	router := chi.NewRouter()
	sessions := auth.NewStore(h.ApplicationPool(), audit.NewPostgresAppender())
	if err := mountBrowserSessionRoutesForTest(router, browserSessionRoutesTestConfig{Store: sessions, ExpectedOrigin: "https://control.example.test", OIDCOnly: true}); err != nil {
		t.Fatal(err)
	}
	if err := MountAccessLifecycleRoutes(router, &AccessLifecycleRoutesConfig{Sessions: sessions, Service: access.NewService(h.ApplicationPool(), audit.NewPostgresAppender()), ExpectedOrigin: "https://control.example.test"}); err != nil {
		t.Fatal(err)
	}
	if err := MountWaveFiveReadRoutes(router, WaveFiveReadRoutesConfig{Sessions: sessions, Access: accessread.NewService(h.ApplicationPool(), 1), Policy: policyread.NewService(h.ApplicationPool(), 1, 1048576), ExpectedOrigin: "https://control.example.test", CursorUTF8Bytes: 4096, ResponseBytes: 1048576}); err != nil {
		t.Fatal(err)
	}
	call := func(login auth.SessionCredentials, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		if method != http.MethodGet {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", "https://control.example.test")
		}
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		csrf := base64.RawURLEncoding.EncodeToString(login.CSRFToken)
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(login.SessionToken), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		request.Header.Set("X-CSRF-Token", csrf)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	newestOwner := func() accessread.User {
		t.Helper()
		response := call(ownerLogin, http.MethodGet, "/api/v1/access/users?role=owner&sort=createdAt&direction=desc", "")
		var page accessread.UserPage
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil || len(page.Items) != 1 {
			t.Fatalf("Owner page: %d %s", response.Code, response.Body)
		}
		return page.Items[0]
	}

	only := newestOwner()
	session := call(ownerLogin, http.MethodGet, "/api/v1/session", "")
	var projected struct {
		Role        string
		Assignments []struct {
			ID, Role string
			Limited  bool
		}
	}
	if session.Code != http.StatusOK || json.Unmarshal(session.Body.Bytes(), &projected) != nil || projected.Role != "owner" || len(projected.Assignments) != 1 || len(only.Assignments) != 1 || projected.Assignments[0].ID != only.Assignments[0].ID || projected.Assignments[0].ID == owner.UserID || projected.Assignments[0].Role != "owner" || projected.Assignments[0].Limited {
		t.Fatalf("session does not match the stored Owner assignment: %d %+v", session.Code, projected)
	}
	if only.ID != owner.UserID || !only.ProtectedOwner || !slices.Equal(only.OwnerProtectionReasons, []access.LifecycleReason{"last-active-owner"}) ||
		only.Lifecycle.Disable.Allowed || only.Lifecycle.Remove.Allowed || len(only.Lifecycle.ChangeRoleOptions) != 0 ||
		only.LastSignInMethod == nil || *only.LastSignInMethod != "sso" {
		t.Fatalf("last Owner projection = %#v", only)
	}
	for name, login := range map[string]auth.SessionCredentials{"the Owner": ownerLogin, "an Admin": adminLogin} {
		for _, tc := range []struct{ method, path, body string }{{http.MethodPost, "/lifecycle", `{"action":"disable"}`}, {http.MethodPost, "/lifecycle", `{"action":"remove"}`}, {http.MethodPut, "/assignments", `{"expectedVersion":"` + only.Version + `","assignments":[{"role":"admin","scope":{"kind":"fleet"}}]}`}} {
			body := tc.body
			if response := call(login, tc.method, "/api/v1/access/users/"+owner.UserID+tc.path, body); response.Code != http.StatusForbidden {
				t.Errorf("%s sends %s for the last Owner: %d %s", name, body, response.Code, response.Body)
			}
		}
	}
	var active bool
	var events int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT state='active' AND EXISTS(SELECT FROM access_assignments WHERE user_id=$1 AND role='owner'),(SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type LIKE 'user.%') FROM users WHERE id=$1`, owner.UserID).Scan(&active, &events); err != nil || !active || events != 0 {
		t.Fatalf("last Owner changed: active=%t events=%d err=%v", active, events, err)
	}

	limited, limitedLogin := signIn("operator")
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET limited=true WHERE user_id=$1`, limited.UserID); err != nil {
		t.Fatal(err)
	}
	limitedSession := call(limitedLogin, http.MethodGet, "/api/v1/session", "")
	var limitedView struct {
		DeviceGroupScoped bool
		Assignments       []struct{ Limited bool }
	}
	if limitedSession.Code != http.StatusOK || json.Unmarshal(limitedSession.Body.Bytes(), &limitedView) != nil || !limitedView.DeviceGroupScoped || len(limitedView.Assignments) != 1 || !limitedView.Assignments[0].Limited {
		t.Fatalf("empty group limit absent from session: %d %+v", limitedSession.Code, limitedView)
	}

	second, _ := signIn("owner")
	if other := newestOwner(); other.ID != second.UserID || other.ProtectedOwner || !other.Lifecycle.Disable.Allowed {
		t.Fatalf("one of two Owners = %#v", other)
	}
	if response := call(ownerLogin, http.MethodPost, "/api/v1/access/users/"+admin.UserID+"/lifecycle", `{"action":"disable"}`); response.Code >= http.StatusBadRequest {
		t.Fatalf("control: the Owner disables an Admin: %d %s", response.Code, response.Body)
	}
}
