//go:build console_bundle

package webui_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/webui"
)

func TestEmbeddedFaroIsRestrictedToConsoleDocuments(t *testing.T) {
	const origin = "https://faro-collector-test-west-1.grafana.net"
	const collector = origin + "/collect/fixture_public-key7"
	request := func(handler http.Handler, method, route string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(method, route, nil))
		return response
	}
	ordinary, err := webui.Handler()
	if err != nil {
		t.Fatal(err)
	}
	page := request(ordinary, http.MethodGet, "/")
	shell := page.Body.String()
	if page.Code != http.StatusOK || page.Header().Get("Content-Security-Policy") != expectedPolicy ||
		strings.Contains(shell, "brewmdm-faro") || !strings.Contains(shell, "</head>") {
		t.Fatal("default console must use the original shell and same-origin policy")
	}
	assets := documentAssets(t, page)
	if len(assets) == 0 {
		t.Fatal("expected a local console asset")
	}
	for _, replay := range []string{"false", "true"} {
		t.Run("replay="+replay, func(t *testing.T) {
			values := map[string]string{"BREWMDM_FARO_COLLECTOR_URL": collector, "BREWMDM_FARO_REPLAY_ENABLED": replay}
			settings, err := config.LoadFaro(func(key string) (string, bool) {
				value, found := values[key]
				return value, found
			}, "preprod")
			if err != nil {
				t.Fatal("valid synthetic collector rejected")
			}
			settings.ReleaseVersion = "v1.2.3"
			handler, err := webui.HandlerWithFaro(settings)
			if err != nil {
				t.Fatal(err)
			}
			meta := `<meta name="brewmdm-faro" content="` + collector + `" data-environment="preprod" data-version="v1.2.3" data-replay="` + replay + `">`
			wantPolicy := strings.Replace(expectedPolicy, "connect-src 'self';", "connect-src 'self' "+origin+";", 1)
			for _, route := range []string{"/", "/devices/fixture"} {
				for _, method := range []string{http.MethodGet, http.MethodHead} {
					res := request(handler, method, route)
					if res.Code != http.StatusOK || res.Header().Get("Content-Security-Policy") != wantPolicy ||
						res.Header().Get("Cache-Control") != "no-store" {
						t.Fatalf("%s %s: unexpected status or headers", method, route)
					}
					body := res.Body.String()
					if method == http.MethodHead {
						if body != "" {
							t.Fatal("HEAD returned a body")
						}
					} else if strings.Count(body, meta) != 1 || strings.Replace(body, meta, "", 1) != shell ||
						strings.Index(body, meta) > strings.Index(body, "</head>") {
						t.Fatalf("%s: expected only one Faro meta element inside the document head", route)
					}
				}
			}
			for _, route := range []string{"/enrol", "/enrol-assets/portal.js", assets[0], "/assets/missing.js", "/api/missing"} {
				res := request(handler, http.MethodGet, route)
				baseline := request(ordinary, http.MethodGet, route)
				if res.Header().Get("Content-Security-Policy") != expectedPolicy || res.Code != baseline.Code ||
					res.Body.String() != baseline.Body.String() || strings.Contains(res.Body.String(), collector) {
					t.Errorf("%s: collector changed a non-console response", route)
				}
			}
		})
	}
}
