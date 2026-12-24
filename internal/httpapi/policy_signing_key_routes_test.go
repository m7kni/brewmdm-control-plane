package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/agentrollout"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type policySigningKeyFake struct {
	err   error
	calls []string
}

func (fake *policySigningKeyFake) SigningKeys(context.Context, auth.Session) (policy.SigningKeys, error) {
	at := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	return policy.SigningKeys{Keys: []policy.SigningKey{
		{Epoch: 2, Fingerprint: strings.Repeat("cd", 32), State: "active", CreatedAt: at, Opens: true},
		{Epoch: 1, Fingerprint: strings.Repeat("ab", 32), State: "retired", CreatedAt: at, RetiredAt: at.Add(time.Hour), Macs: 3},
	}}, fake.err
}

func (fake *policySigningKeyFake) SigningKeyDevices(_ context.Context, _ auth.Session, epoch int64, cursor string) (policy.SigningKeyDevicePage, error) {
	fake.calls = append(fake.calls, fmt.Sprintf("devices %d %s", epoch, cursor))
	return policy.SigningKeyDevicePage{Epoch: epoch, Items: []policy.SigningKeyDevice{{ID: "22222222-2222-4222-8222-222222222222", Name: "Build host", Platform: "linux", HeldBy: "agent"}}}, fake.err
}

func (fake *policySigningKeyFake) ChangeSigningKey(_ context.Context, _ auth.Session, epoch int64, leftBehind *int64) error {
	call := fmt.Sprintf("change %d", epoch)
	if leftBehind != nil {
		call += fmt.Sprintf(" leaving %d", *leftBehind)
	}
	fake.calls = append(fake.calls, call)
	return fake.err
}

func (fake *policySigningKeyFake) RetireSigningKey(_ context.Context, _ auth.Session, epoch int64) error {
	fake.calls = append(fake.calls, fmt.Sprintf("retire %d", epoch))
	return fake.err
}

func (fake *policySigningKeyFake) TrustProfile(context.Context, auth.Session) ([]byte, error) {
	return []byte("<plist/>"), fake.err
}

func TestPolicySigningKeyProfileDownload(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		err  error
		code int
	}{{nil, http.StatusOK}, {agentrollout.ErrUnavailable, http.StatusNotFound}, {auth.ErrSessionUnavailable, http.StatusForbidden}, {errors.New("CANARY-private"), http.StatusServiceUnavailable}} {
		fake := &policySigningKeyFake{err: test.err}
		router := chi.NewRouter()
		if err := MountPolicySigningKeyRoutes(router, PolicySigningKeyRoutesConfig{Sessions: baselineSessions{}, Service: fake, Profile: fake, ExpectedOrigin: baselineOrigin}); err != nil {
			t.Fatal(err)
		}
		response := serveBaseline(router, baselineGet(policySigningKeyPath+"/profile"))
		if response.Code != test.code || strings.Contains(response.Body.String(), "CANARY") || (test.err == nil && (response.Body.String() != "<plist/>" || response.Header().Get("Content-Type") != mobileconfigContentType)) {
			t.Errorf("%v = %d %s", test.err, response.Code, response.Body.String())
		}
	}
}

func TestPolicySigningKeyRoutes(t *testing.T) {
	t.Parallel()
	fake := &policySigningKeyFake{}
	mount := func(sessions OwnerEnrollmentSessions) http.Handler {
		router := chi.NewRouter()
		if err := MountPolicySigningKeyRoutes(router, PolicySigningKeyRoutesConfig{Sessions: sessions, Service: fake, Profile: fake, ExpectedOrigin: baselineOrigin}); err != nil {
			t.Fatal(err)
		}
		return router
	}
	router := mount(baselineSessions{})

	response := serveBaseline(router, baselineGet(policySigningKeyPath))
	want := `{"format":"brewmdm.policy-signing-key.v1","keys":[` +
		`{"epoch":2,"fingerprint":"` + strings.Repeat("cd", 32) + `","state":"active","createdAt":"2026-12-22T09:00:00Z","opens":true,"macs":0},` +
		`{"epoch":1,"fingerprint":"` + strings.Repeat("ab", 32) + `","state":"retired","createdAt":"2026-12-22T09:00:00Z","retiredAt":"2026-12-22T10:00:00Z","opens":false,"macs":3}],"macsAbleToMove":0}`
	if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != want || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("read = %d %s", response.Code, response.Body.String())
	}

	// The status read is available to policy readers. The list of actual
	// devices must reach the stricter activation capability check in the service.
	fake.err = policy.ErrActivationForbidden
	if got := serveBaseline(router, baselineGet(policySigningKeyPath+"?devicesForEpoch=1")); got.Code != http.StatusForbidden {
		t.Fatalf("device list for a policy reader = %d, want 403", got.Code)
	}
	fake.err = nil
	for _, query := range []string{"devicesForEpoch=0", "devicesForEpoch=01", "devicesForEpoch=1&devicesForEpoch=2", "devicesForEpoch=1&cursor=no", "cursor=11111111-1111-4111-8111-111111111111", "unknown=1"} {
		if got := serveBaseline(router, baselineGet(policySigningKeyPath+"?"+query)); got.Code != http.StatusBadRequest {
			t.Errorf("query %q = %d, want 400", query, got.Code)
		}
	}

	const cursor = "11111111-1111-4111-8111-111111111111"
	fake.calls = nil
	response = serveBaseline(router, baselineGet(policySigningKeyPath+"?devicesForEpoch=1&cursor="+cursor))
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || !slices.Equal(fake.calls, []string{"devices 1 " + cursor}) || strings.TrimSpace(response.Body.String()) != `{"epoch":1,"items":[{"id":"22222222-2222-4222-8222-222222222222","name":"Build host","platform":"linux","heldBy":"agent"}],"nextCursor":null}` {
		t.Fatalf("device page = %d %s, calls %v", response.Code, response.Body.String(), fake.calls)
	}
	for _, accepted := range [][3]string{
		{"/change", `{"epoch":2}`, "change 2"},
		{"/change", `{"epoch":2,"macsLeftBehind":0}`, "change 2 leaving 0"},
		{"/1/retire", `{}`, "retire 1"},
	} {
		fake.calls = nil
		response := serveBaseline(router, serviceCertificateRequest(http.MethodPost, policySigningKeyPath+accepted[0], accepted[1]))
		if response.Code != http.StatusOK || !slices.Equal(fake.calls, accepted[2:]) {
			t.Errorf("%s %s = %d, calls %v", accepted[0], accepted[1], response.Code, fake.calls)
		}
	}

	fake.calls = nil
	for _, refused := range [][2]string{
		{"/change", `{}`}, {"/change", `{"epoch":0}`}, {"/change", `{"epoch":2,"macsLeftBehind":-1}`}, {"/change", `{"epoch":2,"macsLeftBehind":null}`},
		{"/change", `{"epoch":2,"force":true}`}, {"/change", `{"epoch":2,"epoch":3}`}, {"/1/retire", `{"macsLeftBehind":3}`}, {"/01/retire", `{}`}, {"/x/retire", `{}`},
	} {
		if response := serveBaseline(router, serviceCertificateRequest(http.MethodPost, policySigningKeyPath+refused[0], refused[1])); response.Code != http.StatusBadRequest {
			t.Errorf("%s %s = %d, want 400", refused[0], refused[1], response.Code)
		}
	}
	elsewhere := serviceCertificateRequest(http.MethodPost, policySigningKeyPath+"/change", `{"epoch":2}`, func(request *http.Request) { request.Header.Set("Origin", "https://elsewhere.example.test") })
	if response := serveBaseline(router, elsewhere); response.Code == http.StatusOK {
		t.Error("a change from another origin was accepted")
	}
	if response := serveBaseline(mount(baselineSessions{reject: true}), serviceCertificateRequest(http.MethodPost, policySigningKeyPath+"/change", `{"epoch":2}`)); response.Code != http.StatusUnauthorized {
		t.Errorf("change without a session = %d", response.Code)
	}
	for _, write := range [][2]string{{"/change", `{"epoch":2}`}, {"/1/retire", `{}`}} {
		other := make([]byte, browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)
		other[0] = 9
		forged := serviceCertificateRequest(http.MethodPost, policySigningKeyPath+write[0], write[1], func(request *http.Request) {
			request.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(other))
		})
		if response := serveBaseline(router, forged); response.Code != http.StatusUnauthorized {
			t.Errorf("%s with a CSRF header that does not match the cookie = %d, want 401", write[0], response.Code)
		}
	}
	if len(fake.calls) != 0 {
		t.Errorf("a refused request reached the service: %v", fake.calls)
	}

	for _, failure := range []struct {
		err  error
		code int
	}{
		{policy.ErrActivationForbidden, http.StatusForbidden}, {policy.ErrPolicyNotFound, http.StatusNotFound},
		{policy.ErrSigningKeyConflict, http.StatusConflict}, {policy.ErrSigningKeyInUse, http.StatusConflict}, {errors.New("CANARY-private"), http.StatusServiceUnavailable},
	} {
		fake.err = failure.err
		response := serveBaseline(router, serviceCertificateRequest(http.MethodPost, policySigningKeyPath+"/1/retire", `{}`))
		inUse := strings.Contains(response.Body.String(), `"error":"signing-key-in-use"`)
		if response.Code != failure.code || inUse != errors.Is(failure.err, policy.ErrSigningKeyInUse) || strings.Contains(response.Body.String(), "CANARY") {
			t.Errorf("%v = %d %s, want %d", failure.err, response.Code, response.Body.String(), failure.code)
		}
	}
}

func TestPolicySigningKeyRoutesAreDocumented(t *testing.T) {
	t.Parallel()
	router, err := NewRouter(RouterConfig{ReleaseVersion: "test-release", Ready: ownerBaselineOpenAPIReadiness{},
		PolicySigningKey: &PolicySigningKeyRoutesConfig{Sessions: baselineSessions{}, Service: &policySigningKeyFake{}, Profile: &policySigningKeyFake{}, ExpectedOrigin: baselineOrigin}})
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	response := serveBaseline(router, baselineGet("/api/v1/openapi.json"))
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &document) != nil {
		t.Fatalf("openapi = %d", response.Code)
	}
	if !strings.Contains(string(document.Paths[policySigningKeyPath]["get"]), `"devicesForEpoch"`) {
		t.Error("the key read does not document the device list")
	}
	for _, route := range [][2]string{{"", "get"}, {"/profile", "get"}, {"/change", "post"}, {"/{epoch}/retire", "post"}} {
		if document.Paths[policySigningKeyPath+route[0]][route[1]] == nil {
			t.Errorf("%s %s is not documented", route[1], route[0])
		}
	}
}
