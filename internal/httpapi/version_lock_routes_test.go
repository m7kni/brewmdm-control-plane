package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type versionLockVisibilityStub struct {
	manifestCalls   int
	assignmentCalls int
	driftCalls      int
	groupLockCalls  int
}

func (stub *versionLockVisibilityStub) GroupLocks(_ context.Context, _ auth.Session) ([]versionlock.GroupLockVisibility, error) {
	stub.groupLockCalls++
	return []versionlock.GroupLockVisibility{}, nil
}

func (stub *versionLockVisibilityStub) Manifests(_ context.Context, _ auth.Session) ([]versionlock.ManifestVisibility, error) {
	stub.manifestCalls++
	return []versionlock.ManifestVisibility{{
		ManifestID: "11111111-1111-4111-8111-111111111111",
		Digest:     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		SnapshotID: "snapshot-a",
		CreatedAt:  time.Date(2026, time.August, 28, 0, 0, 0, 0, time.UTC),
	}}, nil
}

func (stub *versionLockVisibilityStub) Assignments(_ context.Context, _ auth.Session) ([]versionlock.AssignmentVisibility, error) {
	stub.assignmentCalls++
	return []versionlock.AssignmentVisibility{{
		EndpointID:        "22222222-2222-4222-8222-222222222222",
		EffectiveRevision: 3,
		ManifestDigest:    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		SnapshotID:        "snapshot-a",
	}}, nil
}

func (stub *versionLockVisibilityStub) Drift(_ context.Context, _ auth.Session) ([]versionlock.DriftVisibility, error) {
	stub.driftCalls++
	return []versionlock.DriftVisibility{{
		EndpointID: "22222222-2222-4222-8222-222222222222",
		Identity:   "homebrew/core/curl",
		Status:     versionlock.DriftUnproven,
	}}, nil
}

func TestVersionLockVisibilityRoutesRequireOwnerBrowserAuthenticationAndKeepFactsSeparate(t *testing.T) {
	t.Parallel()
	reads := &versionLockVisibilityStub{}
	router := chi.NewRouter()
	config := VersionLockRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: auth.Session{
			ID: "33333333-3333-4333-8333-333333333333", UserID: "44444444-4444-4444-8444-444444444444", Scope: "general",
		}},
		Reads: reads, ExpectedOrigin: "https://control.example.test", ResponseBytes: 16 * 1024,
	}
	if err := MountVersionLockRoutes(router, config); err != nil {
		t.Fatal(err)
	}

	for _, item := range []struct {
		path  string
		calls *int
	}{
		{path: "/api/v1/version-locks", calls: &reads.manifestCalls},
		{path: "/api/v1/version-locks/assignments", calls: &reads.assignmentCalls},
		{path: "/api/v1/version-locks/drift", calls: &reads.driftCalls},
		{path: "/api/v1/version-locks/group-locks", calls: &reads.groupLockCalls},
	} {
		unauthenticated := httptest.NewRequest(http.MethodGet, item.path, nil)
		unauthenticated.Header.Set("Sec-Fetch-Site", "same-origin")
		unauthenticated.Header.Set("Sec-Fetch-Mode", "cors")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, unauthenticated)
		if response.Code != http.StatusUnauthorized || *item.calls != 0 {
			t.Fatalf("unauthenticated %s response=%d calls=%d body=%s", item.path, response.Code, *item.calls, response.Body.String())
		}

		authenticated := httptest.NewRequest(http.MethodGet, item.path, nil)
		addOwnerWaveTwoCredentials(authenticated)
		response = httptest.NewRecorder()
		router.ServeHTTP(response, authenticated)
		if response.Code != http.StatusOK || *item.calls != 1 {
			t.Fatalf("authenticated %s response=%d calls=%d body=%s", item.path, response.Code, *item.calls, response.Body.String())
		}
	}
}

type versionLockSessionAuthorizer struct {
	session auth.Session
	calls   int
}

func (stub *versionLockSessionAuthorizer) AuthorizeSession(_ context.Context, sessionToken, csrfToken []byte, scope authz.SessionScope) (auth.Session, error) {
	stub.calls++
	if scope != auth.GeneralSession || uint64(len(sessionToken)) != browserauth.BrowserAuthGeneralSessionTokenBytes || uint64(len(csrfToken)) != browserauth.BrowserAuthGeneralSessionCsrfTokenBytes || bytes.Equal(sessionToken, csrfToken) {
		return auth.Session{}, errors.New("unexpected browser credentials")
	}
	return stub.session, nil
}

func TestVersionLockVisibilityRoutesAuthenticateBeforeReadingAndRejectMalformedGETs(t *testing.T) {
	t.Parallel()
	sessions := &versionLockSessionAuthorizer{session: auth.Session{
		ID: "33333333-3333-4333-8333-333333333333", UserID: "44444444-4444-4444-8444-444444444444", Scope: auth.GeneralSession,
	}}
	reads := &versionLockVisibilityStub{}
	router := chi.NewRouter()
	if err := MountVersionLockRoutes(router, VersionLockRoutesConfig{
		Sessions: sessions, Reads: reads, ExpectedOrigin: "https://control.example.test", ResponseBytes: 16 * 1024,
	}); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodGet, "/api/v1/version-locks/assignments", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || sessions.calls != 1 || reads.assignmentCalls != 1 || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("authenticated response=%d sessions=%d reads=%d cache=%q body=%s", response.Code, sessions.calls, reads.assignmentCalls, response.Header().Get("Cache-Control"), response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/version-locks/assignments", nil)
	addOwnerWaveTwoCredentials(request)
	otherCSRF := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	request.Header.Set("X-CSRF-Token", otherCSRF)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || sessions.calls != 1 || reads.assignmentCalls != 1 {
		t.Fatalf("mismatched CSRF response=%d sessions=%d reads=%d body=%s", response.Code, sessions.calls, reads.assignmentCalls, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/version-locks/assignments", nil)
	addOwnerWaveTwoCredentials(request)
	request.Header.Del("Sec-Fetch-Mode")
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || sessions.calls != 1 || reads.assignmentCalls != 1 {
		t.Fatalf("missing fetch metadata response=%d sessions=%d reads=%d body=%s", response.Code, sessions.calls, reads.assignmentCalls, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/version-locks/assignments?unexpected=true", nil)
	addOwnerWaveTwoCredentials(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || sessions.calls != 1 || reads.assignmentCalls != 1 {
		t.Fatalf("unexpected query response=%d sessions=%d reads=%d body=%s", response.Code, sessions.calls, reads.assignmentCalls, response.Body.String())
	}
}
