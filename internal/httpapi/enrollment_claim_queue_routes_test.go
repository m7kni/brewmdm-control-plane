package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type enrollmentClaimQueueStub struct {
	list      func(context.Context, auth.Session, string) (EnrollmentClaimQueuePage, error)
	listQuery func(context.Context, auth.Session, EnrollmentClaimQueueQuery) (EnrollmentClaimQueuePage, error)
}

func (stub enrollmentClaimQueueStub) ListEnrollmentClaims(ctx context.Context, session auth.Session, cursor string) (EnrollmentClaimQueuePage, error) {
	return stub.list(ctx, session, cursor)
}

func (stub enrollmentClaimQueueStub) ListEnrollmentClaimsQuery(ctx context.Context, session auth.Session, query EnrollmentClaimQueueQuery) (EnrollmentClaimQueuePage, error) {
	return stub.listQuery(ctx, session, query)
}

func TestEnrollmentClaimQueueRouteAcceptsOnlyActionableStateAndAuthorizesRead(t *testing.T) {
	t.Parallel()
	sessionToken := bytes.Repeat([]byte{0x31}, 32)
	csrfToken := bytes.Repeat([]byte{0x32}, 32)
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: authz.GeneralSession}
	called := false
	router := chi.NewRouter()
	if err := MountEnrollmentClaimQueueRoutes(router, EnrollmentClaimQueueRoutesConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(_ context.Context, gotSession, gotCSRF []byte, scope authz.SessionScope) (auth.Session, error) {
			if !bytes.Equal(gotSession, sessionToken) || !bytes.Equal(gotCSRF, csrfToken) || scope != authz.GeneralSession {
				t.Fatal("unexpected browser authority")
			}
			return session, nil
		}),
		Reads: enrollmentClaimQueueStub{list: func(context.Context, auth.Session, string) (EnrollmentClaimQueuePage, error) {
			return EnrollmentClaimQueuePage{}, ErrEnrollmentClaimQueueUnavailable
		}, listQuery: func(_ context.Context, got auth.Session, query EnrollmentClaimQueueQuery) (EnrollmentClaimQueuePage, error) {
			if got != session || query.Cursor != "next" || query.Filters["state"] != "proof-verified" {
				t.Fatalf("queue read input = %#v %#v", got, query)
			}
			called = true
			return EnrollmentClaimQueuePage{Items: []EnrollmentClaimQueueItem{}}, nil
		}},
		ExpectedOrigin: ownerEnrollmentTestOrigin, CursorUTF8Bytes: 64, ResponseBytes: 4096,
	}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, ownerEnrollmentTestOrigin+"/api/v1/device-enrollment/claims?state=proof-verified&cursor=next", nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(sessionToken), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	//nolint:gosec // The production CSRF cookie is deliberately script-readable.
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(csrfToken), Path: "/", Secure: true, SameSite: http.SameSiteStrictMode})
	request.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(csrfToken))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !called || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("queue response=%d called=%v headers=%v", response.Code, called, response.Header())
	}
	for _, state := range []string{"approved", "proof_verified"} {
		called = false
		bad := httptest.NewRequest(http.MethodGet, ownerEnrollmentTestOrigin+"/api/v1/device-enrollment/claims?state="+state, nil)
		bad.Header.Set("Sec-Fetch-Site", "same-origin")
		bad.Header.Set("Sec-Fetch-Mode", "cors")
		router.ServeHTTP(httptest.NewRecorder(), bad)
		if called {
			t.Fatalf("queue read ran for forbidden state %q", state)
		}
	}
}
