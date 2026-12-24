package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/accessread"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/policyread"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

const waveFiveReadOrigin = "https://console.example.test"

type waveFivePolicyStub struct {
	list func(context.Context, auth.Session, string) (policyread.RevisionPage, error)
	get  func(context.Context, auth.Session, uint64) (policyread.PolicyRevision, error)
}

func (stub waveFivePolicyStub) Current(context.Context, auth.Session) (policyread.CurrentResponse, error) {
	return policyread.CurrentResponse{}, nil
}

func (stub waveFivePolicyStub) ListRevisions(ctx context.Context, session auth.Session, cursor string) (policyread.RevisionPage, error) {
	return stub.list(ctx, session, cursor)
}

func (stub waveFivePolicyStub) ListRevisionsForConsole(ctx context.Context, session auth.Session, query policyread.RevisionQuery) (policyread.RevisionPage, error) {
	return stub.list(ctx, session, query.Cursor)
}

func (stub waveFivePolicyStub) GetRevision(ctx context.Context, session auth.Session, revision uint64) (policyread.PolicyRevision, error) {
	if stub.get == nil {
		return policyread.PolicyRevision{}, policyread.ErrUnavailable
	}
	return stub.get(ctx, session, revision)
}

type waveFiveAccessStub struct {
	users func(context.Context, auth.Session, string) (accessread.UserPage, error)
}

func (stub waveFiveAccessStub) ListUsersForConsole(ctx context.Context, session auth.Session, query accessread.UserQuery) (accessread.UserPage, error) {
	return stub.users(ctx, session, query.Cursor)
}

func TestWaveFiveReadRoutesAuthorizeAndProjectClosedReads(t *testing.T) {
	t.Parallel()
	sessionToken := bytes.Repeat([]byte{0x21}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x32}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: authz.GeneralSession}
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(_ context.Context, gotSession, gotCSRF []byte, scope authz.SessionScope) (auth.Session, error) {
		if !bytes.Equal(gotSession, sessionToken) || !bytes.Equal(gotCSRF, csrfToken) || scope != authz.GeneralSession {
			t.Fatal("unexpected session credentials")
		}
		return session, nil
	})
	called := map[string]bool{}
	policy := waveFivePolicyStub{list: func(_ context.Context, got auth.Session, cursor string) (policyread.RevisionPage, error) {
		if got.ID != session.ID || cursor != "next" {
			t.Fatal("policy input mismatch")
		}
		called["policy"] = true
		return policyread.RevisionPage{Items: []policyread.PolicyRevision{}}, nil
	}}
	access := waveFiveAccessStub{
		users: func(_ context.Context, _ auth.Session, cursor string) (accessread.UserPage, error) {
			if cursor != "next" {
				t.Fatal("user cursor mismatch")
			}
			called["users"] = true
			return accessread.UserPage{Items: []accessread.User{}}, nil
		},
	}
	router := chi.NewRouter()
	if err := MountWaveFiveReadRoutes(router, WaveFiveReadRoutesConfig{Sessions: sessions, Policy: policy, Access: access, ExpectedOrigin: waveFiveReadOrigin, CursorUTF8Bytes: 128, ResponseBytes: 4096}); err != nil {
		t.Fatalf("MountWaveFiveReadRoutes() error = %v", err)
	}
	for _, path := range []string{"/api/v1/policy/revisions?cursor=next", "/api/v1/access/users?cursor=next"} {
		response := httptest.NewRecorder()
		request := waveFiveReadRequest(path, sessionToken, csrfToken)
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("GET %s = %d headers=%v body=%s", path, response.Code, response.Header(), response.Body.String())
		}
	}
	for _, key := range []string{"policy", "users"} {
		if !called[key] {
			t.Fatalf("%s service was not called", key)
		}
	}
}

func TestWaveFiveReadRoutesRejectInvalidCursorAndMissingCSRF(t *testing.T) {
	t.Parallel()
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		t.Fatal("session authority must not run")
		return auth.Session{}, nil
	})
	neverPolicy := waveFivePolicyStub{list: func(context.Context, auth.Session, string) (policyread.RevisionPage, error) {
		t.Fatal("policy must not run")
		return policyread.RevisionPage{}, nil
	}}
	neverAccess := waveFiveAccessStub{
		users: func(context.Context, auth.Session, string) (accessread.UserPage, error) {
			t.Fatal("users must not run")
			return accessread.UserPage{}, nil
		},
	}
	router := chi.NewRouter()
	if err := MountWaveFiveReadRoutes(router, WaveFiveReadRoutesConfig{Sessions: sessions, Policy: neverPolicy, Access: neverAccess, ExpectedOrigin: waveFiveReadOrigin, CursorUTF8Bytes: 4, ResponseBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, waveFiveReadOrigin+"/api/v1/access/users?cursor=oversize", nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid cursor status = %d", response.Code)
	}

	response = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodGet, waveFiveReadOrigin+"/api/v1/access/roles?cursor=x", nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("forbidden cursor status = %d", response.Code)
	}
}

func TestWaveFiveAccessQueriesRejectMutableSortCoordinates(t *testing.T) {
	t.Parallel()
	routes := waveFiveReadRoutes{config: WaveFiveReadRoutesConfig{CursorUTF8Bytes: 128}}
	for _, path := range []string{
		waveFiveReadOrigin + "/api/v1/access/users?sort=state&direction=asc",
		waveFiveReadOrigin + "/api/v1/access/users?sort=role&direction=asc",
	} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		if _, ok := routes.userQuery(request); ok {
			t.Fatalf("user query accepted mutable sort: %s", path)
		}
	}
}

func TestWaveFivePolicyRevisionReturnsNotFound(t *testing.T) {
	t.Parallel()
	sessionToken := bytes.Repeat([]byte{0x21}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x32}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: authz.GeneralSession}, nil
	})
	policy := waveFivePolicyStub{
		list: func(context.Context, auth.Session, string) (policyread.RevisionPage, error) {
			return policyread.RevisionPage{}, nil
		},
		get: func(context.Context, auth.Session, uint64) (policyread.PolicyRevision, error) {
			return policyread.PolicyRevision{}, policyread.ErrNotFound
		},
	}
	access := waveFiveAccessStub{
		users: func(context.Context, auth.Session, string) (accessread.UserPage, error) {
			return accessread.UserPage{}, nil
		},
	}
	router := chi.NewRouter()
	if err := MountWaveFiveReadRoutes(router, WaveFiveReadRoutesConfig{Sessions: sessions, Policy: policy, Access: access, ExpectedOrigin: waveFiveReadOrigin, CursorUTF8Bytes: 128, ResponseBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, waveFiveReadRequest("/api/v1/policy/revisions/999", sessionToken, csrfToken))
	assertPublicFailure(t, response, http.StatusNotFound, "not-found")
}

func waveFiveReadRequest(path string, sessionToken, csrfToken []byte) *http.Request {
	request := httptest.NewRequest(http.MethodGet, waveFiveReadOrigin+path, nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(csrfToken))
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(sessionToken), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(csrfToken), Secure: true, SameSite: http.SameSiteStrictMode}) //nolint:gosec // The CSRF cookie is intentionally browser-readable in production.
	return request
}
