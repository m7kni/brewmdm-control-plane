package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
)

type groupLockFunc func(context.Context, auth.Session, string, *string, uint64) (versionlock.GroupLockChange, error)

func (f groupLockFunc) SetGroupLock(ctx context.Context, session auth.Session, group string, digest *string, expected uint64) (versionlock.GroupLockChange, error) {
	return f(ctx, session, group, digest, expected)
}

func TestVersionLockGroupLockRouteTakesAClosedBodyAndMapsRefusals(t *testing.T) {
	const group = "11111111-1111-4111-8111-111111111111"
	const origin = "https://control.example.test"
	digest := strings.Repeat("a", 64)
	session := auth.Session{ID: "33333333-3333-4333-8333-333333333333", UserID: "44444444-4444-4444-8444-444444444444", Scope: auth.GeneralSession}
	var calls int
	var result error
	var seen struct {
		digest   *string
		expected uint64
	}
	writer := groupLockFunc(func(_ context.Context, caller auth.Session, id string, manifest *string, expected uint64) (versionlock.GroupLockChange, error) {
		calls++
		if caller.ID != session.ID || id != group {
			t.Fatalf("wrong group lock coordinates: %s %s", caller.ID, id)
		}
		seen.digest, seen.expected = manifest, expected
		return versionlock.GroupLockChange{GroupID: id, Revision: expected + 1, ManifestDigest: manifest, Changed: true}, result
	})
	router := chi.NewRouter()
	if err := MountVersionLockRoutes(router, VersionLockRoutesConfig{Sessions: &versionLockSessionAuthorizer{session: session}, Reads: &versionLockVisibilityStub{}, GroupLocks: writer, ExpectedOrigin: origin, ResponseBytes: 1024}); err != nil {
		t.Fatal(err)
	}
	send := func(t *testing.T, body string, alter func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPut, "/api/v1/version-locks/group-locks/"+group, strings.NewReader(body))
		addOwnerWaveTwoCredentials(r)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if alter != nil {
			alter(r)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, r)
		return response
	}
	valid := `{"manifestDigest":"` + digest + `","expectedRevision":0}`
	for _, item := range []struct {
		name  string
		body  string
		alter func(*http.Request)
		want  int
	}{
		{"unauthenticated", valid, func(r *http.Request) { r.Header.Del("Cookie") }, http.StatusUnauthorized},
		{"idempotency key", valid, func(r *http.Request) { r.Header.Set("Idempotency-Key", "fixture-idempotency-key") }, http.StatusBadRequest},
		{"foreign origin", valid, func(r *http.Request) { r.Header.Set("Origin", "https://other.example.test") }, http.StatusBadRequest},
		{"missing revision", `{"manifestDigest":null}`, nil, http.StatusBadRequest},
		{"extra member", `{"manifestDigest":null,"expectedRevision":0,"priority":1}`, nil, http.StatusBadRequest},
		{"quoted revision", `{"manifestDigest":null,"expectedRevision":"1"}`, nil, http.StatusBadRequest},
		{"negative revision", `{"manifestDigest":null,"expectedRevision":-1}`, nil, http.StatusBadRequest},
		{"leading zero revision", `{"manifestDigest":null,"expectedRevision":01}`, nil, http.StatusBadRequest},
		{"fractional revision", `{"manifestDigest":null,"expectedRevision":1.0}`, nil, http.StatusBadRequest},
		{"upper-case digest", `{"manifestDigest":"` + strings.ToUpper(digest) + `","expectedRevision":0}`, nil, http.StatusBadRequest},
		{"short digest", `{"manifestDigest":"aa","expectedRevision":0}`, nil, http.StatusBadRequest},
		{"trailing value", valid + `{}`, nil, http.StatusBadRequest},
	} {
		t.Run(item.name, func(t *testing.T) {
			if response := send(t, item.body, item.alter); response.Code != item.want || calls != 0 {
				t.Fatalf("status=%d calls=%d body=%s", response.Code, calls, response.Body)
			}
		})
	}

	response := send(t, `{"manifestDigest":"`+digest+`","expectedRevision":7}`, nil)
	var body map[string]any
	if response.Code != http.StatusOK || calls != 1 || seen.digest == nil || *seen.digest != digest || seen.expected != 7 || json.Unmarshal(response.Body.Bytes(), &body) != nil ||
		body["revision"] != float64(8) || body["manifestDigest"] != digest || body["changed"] != true || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("set: status=%d calls=%d seen=%+v body=%s", response.Code, calls, seen, response.Body)
	}
	if response := send(t, `{"manifestDigest":null,"expectedRevision":8}`, nil); response.Code != http.StatusOK || calls != 2 || seen.digest != nil || seen.expected != 8 {
		t.Fatalf("withdraw: status=%d calls=%d seen=%+v body=%s", response.Code, calls, seen, response.Body)
	}
	for _, item := range []struct {
		err  error
		want int
		code string
	}{
		{versionlock.ErrForbidden, http.StatusForbidden, ""},
		{versionlock.ErrNotFound, http.StatusNotFound, ""},
		{versionlock.ErrGroupLockChanged, http.StatusConflict, "group-lock-changed"},
		{versionlock.ErrStaleSource, http.StatusConflict, "stale-source"},
		{versionlock.ErrUnavailable, http.StatusServiceUnavailable, ""},
	} {
		result = item.err
		response := send(t, valid, nil)
		var refusal map[string]any
		_ = json.Unmarshal(response.Body.Bytes(), &refusal)
		if response.Code != item.want || item.code != "" && refusal["error"] != item.code {
			t.Errorf("%v: status=%d body=%s", item.err, response.Code, response.Body)
		}
	}
}
