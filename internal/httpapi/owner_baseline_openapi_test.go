package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

type ownerBaselineOpenAPIReadiness struct{}

func (ownerBaselineOpenAPIReadiness) Ready(context.Context) error { return nil }

func TestOwnerBaselineRoutesAreMountedAndDocumented(t *testing.T) {
	t.Parallel()
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "test-release",
		Ready:          ownerBaselineOpenAPIReadiness{},
		OwnerBaseline:  &OwnerBaselineRoutesConfig{Sessions: baselineSessions{}, Service: &baselineFake{}, ExpectedOrigin: baselineOrigin, Limits: baselineLimits(t)},
	})
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("OpenAPI status = %d, body = %s", response.Code, response.Body.String())
	}
	var document struct {
		Paths map[string]map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/api/v1/mdm/baseline/revisions",
		"/api/v1/mdm/baseline/revisions/{revision}/templates/{template}/export",
		"/api/v1/mdm/baseline/revisions/{from}/diff/{to}",
		"/api/v1/mdm/baseline/bindings",
	} {
		operations := document.Paths[path]
		want := 1
		if path == "/api/v1/mdm/baseline/bindings" {
			want = 2 // the read and the write-only save
		}
		if len(operations) != want || operations["get"] == nil {
			t.Errorf("OpenAPI path %q operations = %#v, want GET (and PUT on bindings)", path, operations)
			continue
		}
		raw, _ := json.Marshal(operations["get"])
		for _, want := range []string{"BrowserSessionCookie", "BrowserCSRFCookie", "X-CSRF-Token", `"403"`} {
			if !strings.Contains(string(raw), want) {
				t.Errorf("OpenAPI %q lacks %s", path, want)
			}
		}
	}
	// The page-size bound follows the Owner API limits source, and an oversized
	// document is a server fault, not a documented client response.
	bindings, _ := json.Marshal(document.Paths["/api/v1/mdm/baseline/bindings"]["get"])
	if !strings.Contains(string(bindings), `"maximum":`+strconv.FormatUint(baselineLimits(t).PageItems, 10)) || strings.Contains(string(bindings), `"413"`) {
		t.Errorf("bindings operation does not follow pageItems: %s", bindings)
	}
	save, _ := json.Marshal(document.Paths["/api/v1/mdm/baseline/bindings"]["put"])
	for _, want := range []string{"BrowserSessionCookie", "X-CSRF-Token", "MDMBaselineBindingSaveV1", "MDMBaselineBindingSummaryV1", "At most " + strconv.FormatUint(baselineLimits(t).MDMBaselineBindingRequestBytes, 10) + " bytes", `"403"`} {
		if !strings.Contains(string(save), want) {
			t.Errorf("binding save OpenAPI lacks %s: %s", want, save)
		}
	}
	// The bound value is declared write-only in the referenced component schema.
	if !strings.Contains(response.Body.String(), `"writeOnly":true`) {
		t.Error("binding save schema does not mark the bound value writeOnly")
	}
	// An unauthenticated request reaches the mounted route and is refused.
	probe := httptest.NewRecorder()
	router.ServeHTTP(probe, httptest.NewRequest(http.MethodGet, "/api/v1/mdm/baseline/revisions", nil))
	if probe.Code != http.StatusBadRequest && probe.Code != http.StatusUnauthorized {
		t.Fatalf("mounted route answered %d", probe.Code)
	}
}
