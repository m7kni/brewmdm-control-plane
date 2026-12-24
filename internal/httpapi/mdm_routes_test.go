package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

type mdmRouterReadiness struct{}

func (mdmRouterReadiness) Ready(context.Context) error { return nil }

func TestMDMRoutesAreAbsentUnlessConfigured(t *testing.T) {
	t.Parallel()
	router, err := NewRouter(RouterConfig{ReleaseVersion: "test", Ready: mdmRouterReadiness{}, UI: http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusTeapot) })})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{mdm.CheckInPath, mdm.ConnectPath, mdm.DiscoveryPath, "/mdm/v1/scep", "/mdm/v1/ade/enroll"} {
		request := httptest.NewRequest(http.MethodPut, path, nil)
		if path == "/mdm/v1/ade/enroll" {
			request.Method = http.MethodPost
		}
		if path == mdm.DiscoveryPath {
			request.Method = http.MethodGet
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound {
			t.Fatalf("disabled %s status = %d, want 404", path, response.Code)
		}
	}
}

func TestMDMRoutesMountOnlyTheFrozenMethods(t *testing.T) {
	t.Parallel()
	handler := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusNoContent) })
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "test",
		Ready:          mdmRouterReadiness{},
		MDM:            &MDMRoutesConfig{ADE: handler, CheckIn: handler, Connect: handler, Discovery: handler, SCEP: handler},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []*http.Request{
		httptest.NewRequest(http.MethodPost, "/mdm/v1/ade/enroll", nil),
		httptest.NewRequest(http.MethodPut, mdm.CheckInPath, nil),
		httptest.NewRequest(http.MethodPut, mdm.ConnectPath, nil),
		httptest.NewRequest(http.MethodGet, mdm.DiscoveryPath, nil),
		httptest.NewRequest(http.MethodGet, "/mdm/v1/scep?operation=GetCACert", nil),
		httptest.NewRequest(http.MethodPost, "/mdm/v1/scep?operation=PKIOperation", nil),
	} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusNoContent {
			t.Fatalf("%s %s status = %d", request.Method, request.URL.Path, response.Code)
		}
	}
}

func TestMDMADEOptionalRouteNeverMountsOtherMethods(t *testing.T) {
	t.Parallel()
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	for _, enabled := range []bool{false, true} {
		c := &MDMRoutesConfig{CheckIn: handler, Connect: handler, SCEP: handler}
		if enabled {
			c.ADE = handler
		}
		router, err := NewRouter(RouterConfig{ReleaseVersion: "test", Ready: mdmRouterReadiness{}, MDM: c})
		if err != nil {
			t.Fatal(err)
		}
		for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodPost} {
			out := httptest.NewRecorder()
			router.ServeHTTP(out, httptest.NewRequest(method, "/mdm/v1/ade/enroll", nil))
			want := http.StatusNotFound
			if enabled {
				want = http.StatusMethodNotAllowed
				if method == http.MethodPost {
					want = http.StatusNoContent
				}
			}
			if out.Code != want {
				t.Fatalf("enabled=%t method=%s status=%d", enabled, method, out.Code)
			}
		}
	}
}

func TestMDMRoutesRejectIncompleteConfiguration(t *testing.T) {
	t.Parallel()
	if router, err := NewRouter(RouterConfig{ReleaseVersion: "test", Ready: mdmRouterReadiness{}, MDM: &MDMRoutesConfig{}}); err == nil || router != nil {
		t.Fatalf("NewRouter() = %v, %v", router, err)
	}
}

// Unconfigured instances expose none of the account-driven ceremony. With the
// console bundle mounted, the well-known discovery path is a 404, never the
// console page: a device reads an error status as "no service here" and can
// fall back to Apple's discovery, but a 200 that is not JSON cancels its
// enrolment. Literal paths keep this guard independent of the package that
// will serve them.
func TestAccountDrivenEnrolmentAbsentFromProductionRouter(t *testing.T) {
	t.Parallel()
	console := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusTeapot) })
	protocol := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusNoContent) })
	for _, mdmConfig := range []*MDMRoutesConfig{nil, {ADE: protocol, CheckIn: protocol, Connect: protocol, Discovery: protocol, SCEP: protocol}} {
		router, err := NewRouter(RouterConfig{ReleaseVersion: "dark-account-driven", Ready: mdmRouterReadiness{}, UI: console, MDM: mdmConfig})
		if err != nil {
			t.Fatal(err)
		}
		for _, probe := range []struct{ method, target string }{
			{http.MethodGet, "/.well-known/com.apple.remotemanagement"},
			{http.MethodGet, "/.well-known/com.apple.remotemanagement?user-identifier=person%40corp.example&model-family=iPhone"},
			{http.MethodPost, "/mdm/v1/account-driven/enrol"},
			{http.MethodGet, "/mdm/v1/account-driven/authenticate?user-identifier=person%40corp.example"},
			{http.MethodGet, "/mdm/v1/account-driven/employee/callback?code=synthetic&state=synthetic"},
		} {
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(probe.method, probe.target, nil))
			if response.Code != http.StatusNotFound {
				t.Fatalf("MDM mounted=%t: %s %s status = %d, want 404", mdmConfig != nil, probe.method, probe.target, response.Code)
			}
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
		if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "account-driven") || strings.Contains(response.Body.String(), "com.apple.remotemanagement") {
			t.Fatalf("MDM mounted=%t: OpenAPI status %d or it describes account-driven enrolment", mdmConfig != nil, response.Code)
		}
	}
}
