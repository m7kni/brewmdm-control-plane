package main

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// Probe the same composition as runServer, not an optional router assembled
// with the policy injected by the test.
func TestServingOIDCAdmissionIsRevisionedAndDefaultOff(t *testing.T) {
	idp := newFixtureIdentityProvider(t)
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	console := startFirstOwnerConsole(t.Context(), t, startLedgerSchemaHarness(t), idp, servingEnvironment(idp.server.URL))
	const path = "/api/v1/oidc/admission"
	var policy struct {
		JITEnabled bool  `json:"jitEnabled"`
		Revision   int64 `json:"revision"`
	}
	anonymous := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, firstOwnerOrigin+path, nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	console.handler.ServeHTTP(anonymous, request)
	if anonymous.Code != http.StatusUnauthorized && anonymous.Code != http.StatusBadRequest {
		t.Fatalf("admission without a session = %d, want a header or authentication refusal", anonymous.Code)
	}
	owner := console.signIn(oidcOnlySubject)
	if status := console.call(owner, http.MethodGet, path, "", &policy); status != http.StatusOK || policy.JITEnabled || policy.Revision != 1 {
		t.Fatalf("initial admission = %d, %+v", status, policy)
	}
	if status := console.call(owner, http.MethodPut, path, `{"jitEnabled":true,"expectedRevision":1,"providerAssignmentRestricted":false}`, nil); status != http.StatusBadRequest {
		t.Fatalf("admission enabled without confirmed assignment restriction: %d", status)
	}
	const update = `{"jitEnabled":true,"expectedRevision":1,"providerAssignmentRestricted":true}`
	refused := console.browserRequest(owner, http.MethodPut, path, update)
	var refusal struct {
		Code  string `json:"error"`
		Cause string `json:"cause"`
	}
	if refused.Code != http.StatusForbidden {
		t.Fatalf("admission without elevated proof = %d, want 403", refused.Code)
	}
	if err := json.Unmarshal(refused.Body.Bytes(), &refusal); err != nil || refusal.Code != "step-up-required" {
		t.Errorf("admission without elevated proof = %q (%v), want step-up-required", refused.Body.String(), err)
	}
	if !strings.Contains(refusal.Cause, "your organisation's identity provider") || strings.Contains(refusal.Cause, "passkey") {
		t.Errorf("admission refusal did not guide organisation confirmation: %q", refusal.Cause)
	}
	if status := console.call(owner, http.MethodGet, path, "", &policy); status != http.StatusOK || policy.JITEnabled || policy.Revision != 1 {
		t.Fatalf("refused write changed admission: %d, %+v", status, policy)
	}
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	if status := console.call(owner, http.MethodPut, path, update, &policy); status != http.StatusOK || !policy.JITEnabled || policy.Revision != 2 {
		t.Fatalf("updated admission = %d, %+v", status, policy)
	}
	if status := console.call(owner, http.MethodPut, path, update, nil); status != http.StatusConflict {
		t.Fatalf("admission accepted a stale revision: %d", status)
	}
	for _, method := range []string{http.MethodPost, http.MethodPatch, http.MethodDelete} {
		if status := console.call(owner, method, path, update, nil); status != http.StatusNotFound && status != http.StatusMethodNotAllowed {
			t.Errorf("%s admission = %d, want no operation", method, status)
		}
	}
	const connection = "/api/v1/oidc/connection"
	const rotate = connection + "/rotate"
	if status := console.call(owner, http.MethodGet, connection, "", nil); status != http.StatusOK {
		t.Errorf("read startup binding = %d, want 200", status)
	}
	for endpoint, want := range map[string]int{connection: http.StatusMethodNotAllowed, rotate: http.StatusNotFound} {
		if status := console.call(owner, http.MethodPost, endpoint, "", nil); status != want {
			t.Errorf("POST %s = %d, want %d from the router", endpoint, status, want)
		}
	}
	var document struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if status := console.call(owner, http.MethodGet, "/api/v1/openapi.json", "", &document); status != http.StatusOK {
		t.Fatalf("read OpenAPI = %d, want 200", status)
	}
	for endpoint, want := range map[string][]string{path: {"get", "put"}, connection: {"get"}} {
		if got := slices.Sorted(maps.Keys(document.Paths[endpoint])); !slices.Equal(got, want) {
			t.Errorf("OpenAPI operations at %s = %v, want %v", endpoint, got, want)
		}
	}
	if _, ok := document.Paths[rotate]; ok {
		t.Errorf("OpenAPI still advertises retired binding rotation at %s", rotate)
	}
}

func TestOnlyStartupBoundRoutesComposeOIDCAdmission(t *testing.T) {
	assertServingSourceSites(t, map[string][]string{
		"NewPostgresAdmission": {"oidc_only_services.go:newStartupBoundOIDCRoutes"},
	})
}
