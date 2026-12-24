package mdm_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

func TestDiscoveryHandlerServesDocumentedServiceConfig(t *testing.T) {
	t.Parallel()

	handler, err := mdm.NewDiscoveryHandler(mdm.DiscoveryConfig{
		EnrollmentURL:  "https://control.example.test/mdm/v1/enrol",
		AnchorCertsURL: "https://control.example.test/mdm/v1/anchor-certs",
	})
	if err != nil {
		t.Fatalf("NewDiscoveryHandler() error = %v", err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, mdm.DiscoveryPath, nil))

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusOK)
	}
	if got := response.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := response.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	var document map[string]string
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode service config: %v", err)
	}
	want := map[string]string{
		"dep_enrollment_url":   "https://control.example.test/mdm/v1/enrol",
		"dep_anchor_certs_url": "https://control.example.test/mdm/v1/anchor-certs",
	}
	if !reflect.DeepEqual(document, want) {
		t.Fatalf("service config = %#v, want %#v", document, want)
	}
}

func TestDiscoveryHandlerIncludesOnlyConfiguredTrustProfile(t *testing.T) {
	t.Parallel()

	handler, err := mdm.NewDiscoveryHandler(mdm.DiscoveryConfig{
		EnrollmentURL:   "https://control.example.test/mdm/v1/enrol",
		AnchorCertsURL:  "https://control.example.test/mdm/v1/anchor-certs",
		TrustProfileURL: "https://control.example.test/mdm/v1/trust-profile",
	})
	if err != nil {
		t.Fatalf("NewDiscoveryHandler() error = %v", err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, mdm.DiscoveryPath, nil))
	var document map[string]string
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode service config: %v", err)
	}
	if got := document["trust_profile_url"]; got != "https://control.example.test/mdm/v1/trust-profile" {
		t.Fatalf("trust_profile_url = %q", got)
	}
}

func TestDiscoveryHandlerRejectsUnsafeConfigurationAndNeverReturns401(t *testing.T) {
	t.Parallel()

	for _, config := range []mdm.DiscoveryConfig{
		{},
		{EnrollmentURL: "http://control.example.test/enrol", AnchorCertsURL: "https://control.example.test/anchors"},
		{EnrollmentURL: "https://user@control.example.test/enrol", AnchorCertsURL: "https://control.example.test/anchors"},
		{EnrollmentURL: "https://control.example.test/enrol", AnchorCertsURL: "https://control.example.test/anchors\nother"},
		{EnrollmentURL: "https://control.example.test/enrol", AnchorCertsURL: "https://anchors.example.test/anchors"},
	} {
		if _, err := mdm.NewDiscoveryHandler(config); err == nil {
			t.Fatalf("NewDiscoveryHandler(%#v) error = nil", config)
		}
	}

	handler, err := mdm.NewDiscoveryHandler(mdm.DiscoveryConfig{
		EnrollmentURL:  "https://control.example.test/mdm/v1/enrol",
		AnchorCertsURL: "https://control.example.test/mdm/v1/anchor-certs",
	})
	if err != nil {
		t.Fatalf("NewDiscoveryHandler() error = %v", err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, mdm.DiscoveryPath, nil))
	if response.Code != http.StatusMethodNotAllowed || response.Code == http.StatusUnauthorized {
		t.Fatalf("POST status = %d, want %d and never 401", response.Code, http.StatusMethodNotAllowed)
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, mdm.DiscoveryPath+"?tenant=other", nil))
	if response.Code != http.StatusNotFound || response.Code == http.StatusUnauthorized {
		t.Fatalf("query status = %d, want %d and never 401", response.Code, http.StatusNotFound)
	}
}

func TestFrozenMDMIngressPaths(t *testing.T) {
	t.Parallel()
	if mdm.CheckInPath != "/mdm/v1/checkin" || mdm.ConnectPath != "/mdm/v1/connect" || mdm.DiscoveryPath != "/MDMServiceConfig" {
		t.Fatalf("MDM paths = %q, %q, %q", mdm.CheckInPath, mdm.ConnectPath, mdm.DiscoveryPath)
	}
}
