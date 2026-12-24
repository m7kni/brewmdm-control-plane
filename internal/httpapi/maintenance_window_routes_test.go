package httpapi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const maintenanceWindowTestOrigin = "https://console.example.test"

func browserMaintenanceWindowRequest(method, target string, mutate func(*http.Request)) *http.Request {
	request := httptest.NewRequest(method, target, nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if mutate != nil {
		mutate(request)
	}
	return request
}

// The deployed console sends an ordinary same-origin fetch GET, which carries
// Sec-Fetch-Site and Sec-Fetch-Mode but no Origin header. BMC-0104.01: the
// read validator rejected that exact shape with 400 on stage.
func TestMaintenanceWindowValidReadAcceptsBrowserGetWithoutOrigin(t *testing.T) {
	t.Parallel()
	routes := maintenanceWindowRoutes{config: MaintenanceWindowRoutesConfig{ExpectedOrigin: maintenanceWindowTestOrigin}}
	if !routes.validRead(browserMaintenanceWindowRequest(http.MethodGet, "/api/v1/maintenance-windows", nil)) {
		t.Fatal("same-origin browser GET without Origin was rejected")
	}
	if !routes.validRead(browserMaintenanceWindowRequest(http.MethodGet, "/api/v1/maintenance-windows", func(request *http.Request) {
		request.Header.Set("Origin", maintenanceWindowTestOrigin)
	})) {
		t.Fatal("same-origin browser GET carrying the expected Origin was rejected")
	}
	rejected := map[string]func(*http.Request){
		"query string":         func(request *http.Request) { request.URL.RawQuery = "scope=fleet" },
		"content type":         func(request *http.Request) { request.Header.Set("Content-Type", "application/json") },
		"content encoding":     func(request *http.Request) { request.Header.Set("Content-Encoding", "gzip") },
		"idempotency key":      func(request *http.Request) { request.Header.Set("Idempotency-Key", "0123456789abcdef") },
		"cross-site fetch":     func(request *http.Request) { request.Header.Set("Sec-Fetch-Site", "cross-site") },
		"navigate fetch mode":  func(request *http.Request) { request.Header.Set("Sec-Fetch-Mode", "navigate") },
		"missing fetch site":   func(request *http.Request) { request.Header.Del("Sec-Fetch-Site") },
		"duplicate fetch mode": func(request *http.Request) { request.Header.Add("Sec-Fetch-Mode", "cors") },
		"body": func(request *http.Request) {
			request.ContentLength = 2
			request.Body = io.NopCloser(strings.NewReader("{}"))
		},
	}
	for name, mutate := range rejected {
		if routes.validRead(browserMaintenanceWindowRequest(http.MethodGet, "/api/v1/maintenance-windows", mutate)) {
			t.Fatalf("read validation accepted a request with %s", name)
		}
	}
	if routes.validRead(nil) {
		t.Fatal("read validation accepted a nil request")
	}
}

func TestMaintenanceWindowValidDeleteStillRequiresExactOrigin(t *testing.T) {
	t.Parallel()
	routes := maintenanceWindowRoutes{config: MaintenanceWindowRoutesConfig{ExpectedOrigin: maintenanceWindowTestOrigin}}
	target := "/api/v1/maintenance-windows/5b1e8d2c-2f3a-4c5d-8e9f-0a1b2c3d4e5f"
	if routes.validDelete(browserMaintenanceWindowRequest(http.MethodDelete, target, nil)) {
		t.Fatal("delete without Origin was accepted")
	}
	if routes.validDelete(browserMaintenanceWindowRequest(http.MethodDelete, target, func(request *http.Request) {
		request.Header.Set("Origin", "https://attacker.example.test")
	})) {
		t.Fatal("delete with a foreign Origin was accepted")
	}
	if !routes.validDelete(browserMaintenanceWindowRequest(http.MethodDelete, target, func(request *http.Request) {
		request.Header.Set("Origin", maintenanceWindowTestOrigin)
	})) {
		t.Fatal("delete with the exact Origin was rejected")
	}
}
