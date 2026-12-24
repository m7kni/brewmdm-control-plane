package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
)

type authorFunc func(context.Context, auth.Session, string, int64, []byte) (versionlock.ManifestVisibility, error)

func (f authorFunc) Author(ctx context.Context, session auth.Session, id string, revision int64, raw []byte) (versionlock.ManifestVisibility, error) {
	return f(ctx, session, id, revision, raw)
}

func TestVersionLockAuthorRouteUsesBrowserAuthorityAndPinnedSourceRevision(t *testing.T) {
	t.Parallel()
	const id = "11111111-1111-4111-8111-111111111111"
	const origin = "https://control.example.test"
	const raw = `{"payload":"unchanged snapshot bytes"}`
	session := auth.Session{ID: "33333333-3333-4333-8333-333333333333", UserID: "44444444-4444-4444-8444-444444444444", Scope: auth.GeneralSession}
	calls := 0
	author := authorFunc(func(_ context.Context, caller auth.Session, brewfile string, revision int64, document []byte) (versionlock.ManifestVisibility, error) {
		calls++
		if caller.ID != session.ID || brewfile != id || revision != 2 || string(document) != raw {
			t.Fatalf("wrong author coordinates: %s %s %d", caller.ID, brewfile, revision)
		}
		return versionlock.ManifestVisibility{ManifestID: id}, nil
	})
	router := chi.NewRouter()
	if err := MountVersionLockRoutes(router, VersionLockRoutesConfig{Sessions: &versionLockSessionAuthorizer{session: session}, Reads: &versionLockVisibilityStub{}, Author: author, ExpectedOrigin: origin, ResponseBytes: 1024}); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		name        string
		revision    string
		alter       func(*http.Request)
		want, calls int
	}{
		{"unauthenticated", "2", func(r *http.Request) { r.Header.Del("Cookie") }, http.StatusUnauthorized, 0},
		{"incorrect revision encoding", "02", nil, http.StatusBadRequest, 0},
		{"author", "2", nil, http.StatusOK, 1},
	} {
		t.Run(item.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/v1/version-locks/brewfiles/"+id+"/revisions/"+item.revision, strings.NewReader(raw))
			addOwnerWaveTwoCredentials(r)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", origin)
			if item.alter != nil {
				item.alter(r)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, r)
			if response.Code != item.want || calls != item.calls {
				t.Fatalf("status=%d calls=%d body=%s", response.Code, calls, response.Body)
			}
		})
	}
}
