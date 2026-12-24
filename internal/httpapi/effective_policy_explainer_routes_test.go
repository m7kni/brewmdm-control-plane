package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
)

type effectivePolicyExplainerStub struct {
	result   policy.EffectivePolicyExplanation
	calls    int
	deviceID string
	session  auth.Session
	err      error
}

func (stub *effectivePolicyExplainerStub) ExplainForOwner(_ context.Context, session auth.Session, deviceID string) (policy.EffectivePolicyExplanation, error) {
	stub.calls++
	stub.session = session
	stub.deviceID = deviceID
	return stub.result, stub.err
}

func TestEffectivePolicyExplainerRouteUsesOwnerBrowserContract(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "33333333-3333-4333-8333-333333333333", UserID: "44444444-4444-4444-8444-444444444444", Scope: auth.GeneralSession}
	deviceID := "11111111-1111-4111-8111-111111111111"
	explainer := &effectivePolicyExplainerStub{result: policy.EffectivePolicyExplanation{
		DeviceID: deviceID, BaselineRevision: 2, EffectiveRevision: nil, LastAcknowledgedAt: nil,
		Source:  policy.EffectivePolicyExplanationSource{PolicyRevision: 2, Selector: "fleet", Group: nil, Brewfiles: []policy.EffectivePolicyExplanationBrewfile{}},
		Entries: []policy.EffectivePolicyExplanationEntry{},
	}}
	router := chi.NewRouter()
	if err := MountEffectivePolicyExplainerRoutes(router, EffectivePolicyExplainerRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: session}, Explainer: explainer, ExpectedOrigin: "https://control.example.test", ResponseBytes: 4096,
	}); err != nil {
		t.Fatalf("MountEffectivePolicyExplainerRoutes() error = %v", err)
	}

	unauthenticated := httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+deviceID+"/effective-policy", nil)
	unauthenticated.Header.Set("Sec-Fetch-Site", "same-origin")
	unauthenticated.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, unauthenticated)
	if response.Code != http.StatusUnauthorized || explainer.calls != 0 {
		t.Fatalf("unauthenticated response=%d calls=%d body=%s", response.Code, explainer.calls, response.Body.String())
	}

	request := httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+deviceID+"/effective-policy", nil)
	addOwnerWaveTwoCredentials(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Type") != "application/json" || explainer.calls != 1 {
		t.Fatalf("authenticated response=%d headers=%v calls=%d body=%s", response.Code, response.Header(), explainer.calls, response.Body.String())
	}
	if explainer.session != session || explainer.deviceID != deviceID {
		t.Fatalf("explainer input session=%#v deviceID=%q", explainer.session, explainer.deviceID)
	}

	for _, path := range []string{
		"/api/v1/devices/" + deviceID + "/effective-policy?unexpected=true",
		"/api/v1/devices/" + deviceID + "/effective-policy?",
	} {
		request = httptest.NewRequest(http.MethodGet, path, nil)
		addOwnerWaveTwoCredentials(request)
		response = httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest || explainer.calls != 1 {
			t.Fatalf("invalid request %q response=%d calls=%d body=%s", path, response.Code, explainer.calls, response.Body.String())
		}
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+deviceID+"/effective-policy", strings.NewReader("body"))
	addOwnerWaveTwoCredentials(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || explainer.calls != 1 {
		t.Fatalf("body-bearing request response=%d calls=%d body=%s", response.Code, explainer.calls, response.Body.String())
	}
}
