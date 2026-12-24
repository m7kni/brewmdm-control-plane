//go:build console_bundle

package webui_test

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/webui"
	"golang.org/x/net/html"
)

// Exercise the embedded handler installed by brewmdmd, not files read from a
// source tree or a preview server with its own fallback.
func TestEmbeddedEmployeeEnrolmentHasItsOwnBundle(t *testing.T) {
	t.Parallel()
	handler, err := webui.Handler()
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, target string) *httptest.ResponseRecorder {
		t.Helper()
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(method, "https://console.example.test"+target, nil))
		return response
	}
	page := request(http.MethodGet, "/enrol?result=refused")
	if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != "no-store" || page.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("enrolment document: status %d, headers %v", page.Code, page.Header())
	}
	wantDocumentAssets := []string{"/enrol-assets/portal.css", "/enrol-assets/portal.js"}
	assets := documentAssets(t, page)
	if !slices.Equal(assets, wantDocumentAssets) {
		t.Fatalf("enrolment document loads %q, want only %q", assets, wantDocumentAssets)
	}
	for route, contentType := range map[string]string{
		"/enrol-assets/portal.js":                      "javascript",
		"/enrol-assets/portal.css":                     "text/css",
		"/enrol-assets/space-grotesk-latin.woff2":      "font/woff2",
		"/enrol-assets/space-grotesk-latin-ext.woff2":  "font/woff2",
		"/enrol-assets/space-grotesk-vietnamese.woff2": "font/woff2",
	} {
		asset := request(http.MethodGet, route)
		if asset.Code != http.StatusOK || asset.Body.Len() == 0 || !strings.Contains(asset.Header().Get("Content-Type"), contentType) || asset.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("GET %s: status %d, bytes %d, headers %v", route, asset.Code, asset.Body.Len(), asset.Header())
		}
	}
	for _, route := range []string{"/enrol", "/enrol-assets/portal.js"} {
		if response := request(http.MethodHead, route); response.Code != http.StatusOK || response.Body.Len() != 0 {
			t.Errorf("HEAD %s: status %d, bytes %d", route, response.Code, response.Body.Len())
		}
		if response := request(http.MethodPost, route); response.Code != http.StatusMethodNotAllowed || response.Body.Len() != 0 {
			t.Errorf("POST %s: status %d, bytes %d", route, response.Code, response.Body.Len())
		}
	}
	for _, route := range []string{"/enrol/", "/enrol/other", "/%65nrol", "/enrol.html", "/enrol-assets", "/enrol-assets/other", "/enrol-assets/extra.js", "/enrol-assets//portal.js", "/enrol-assets/%70ortal.js"} {
		if response := request(http.MethodGet, route); response.Code != http.StatusNotFound {
			t.Errorf("GET %s: status %d, want 404", route, response.Code)
		}
	}
	for _, source := range documentAssets(t, request(http.MethodGet, "/")) {
		if !strings.HasPrefix(source, "/assets/") {
			t.Errorf("console document loads %q outside the console bundle", source)
		}
	}
}

func documentAssets(t *testing.T, response *httptest.ResponseRecorder) []string {
	t.Helper()
	doc, err := html.Parse(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	var assets []string
	for node := range doc.Descendants() {
		if node.Type != html.ElementNode || (node.Data != "script" && node.Data != "link") {
			continue
		}
		for _, attr := range node.Attr {
			if (attr.Key == "src" || attr.Key == "href") && !strings.HasPrefix(attr.Val, "data:") {
				assets = append(assets, attr.Val)
			}
		}
	}
	slices.Sort(assets)
	return assets
}
