package httpapi

import (
	"bytes"
	"context"
	"log/slog"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/trace/noop"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
)

func TestDeviceHostGateRefusalsAreLoggedAndCounted(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	gateway, err := obs.NewGatewayWithProviders(logger, obs.Resource{ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo}, provider, noop.NewTracerProvider())
	if err != nil {
		t.Fatal(err)
	}
	config := fullManifestRouterConfig(t)
	config.Logger = logger
	config.Observe = gateway
	router := composeFullManifestRouter(t, config)
	gated, err := ComposeDeviceHostGate(router, deviceGateTestOrigin, "", DeviceHostGateObservability{Logger: logger, Observe: gateway})
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		response := httptest.NewRecorder()
		gated.ServeHTTP(response, deviceGateRequest(method, "/api/v1/owner/secret-path?token=secret-query", "stage.example"))
		if response.Code != http.StatusNotFound || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("not closed: %v", response)
		}
	}
	if strings.Count(output.String(), "brewmdm.http.request.completed") != 2 || !strings.Contains(output.String(), `"brewmdm.failure.reason":"device_host_refused"`) {
		t.Fatalf("missing closed access logs: %s", &output)
	}
	var metrics metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &metrics); err != nil {
		t.Fatal(err)
	}
	var count int64
	for _, scope := range metrics.ScopeMetrics {
		for _, metric := range scope.Metrics {
			if metric.Name != "brewmdm.http.server.requests" {
				continue
			}
			for _, point := range metric.Data.(metricdata.Sum[int64]).DataPoints {
				count += point.Value
			}
		}
	}
	if count != 2 {
		t.Fatalf("refusal counter = %d, want 2; logs: %s", count, &output)
	}
	for _, secret := range []string{"secret-path", "secret-query", "token=", "stage.example"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("leaked %q: %s", secret, &output)
		}
	}
}

const (
	deviceGateTestOrigin   = "https://stage.example"
	deviceGateTestManifest = "0123456789abcdef0123456789abcdef"
)

// deviceGateAllowlist is the D-L200-08 device route set, as manifest keys.
var deviceGateAllowlist = map[string]bool{
	"POST /app/v1/session":                                  true,
	"GET /app/v1/organisation":                              true,
	"GET /app/v1/device":                                    true,
	"GET /app/v1/notices":                                   true,
	"POST /app/v1/notices/{id}/read":                        true,
	"PUT /mdm/v1/checkin":                                   true,
	"PUT /mdm/v1/connect":                                   true,
	"GET /mdm/v1/acme/directory":                            true,
	"GET /mdm/v1/acme/new-nonce":                            true,
	"HEAD /mdm/v1/acme/new-nonce":                           true,
	"POST /mdm/v1/acme/new-account":                         true,
	"POST /mdm/v1/acme/new-order":                           true,
	"POST /mdm/v1/acme/account/{acmeId}":                    true,
	"POST /mdm/v1/acme/account/{acmeId}/orders":             true,
	"POST /mdm/v1/acme/order/{acmeId}":                      true,
	"POST /mdm/v1/acme/authz/{acmeId}":                      true,
	"POST /mdm/v1/acme/chall/{acmeId}":                      true,
	"POST /mdm/v1/acme/order/{acmeId}/finalize":             true,
	"POST /mdm/v1/acme/cert/{acmeId}":                       true,
	"GET /mdm/v1/service-ca/acme/directory":                 true,
	"GET /mdm/v1/service-ca/acme/new-nonce":                 true,
	"HEAD /mdm/v1/service-ca/acme/new-nonce":                true,
	"POST /mdm/v1/service-ca/acme/new-account":              true,
	"POST /mdm/v1/service-ca/acme/new-order":                true,
	"POST /mdm/v1/service-ca/acme/account/{acmeId}":         true,
	"POST /mdm/v1/service-ca/acme/account/{acmeId}/orders":  true,
	"POST /mdm/v1/service-ca/acme/order/{acmeId}":           true,
	"POST /mdm/v1/service-ca/acme/authz/{acmeId}":           true,
	"POST /mdm/v1/service-ca/acme/chall/{acmeId}":           true,
	"POST /mdm/v1/service-ca/acme/order/{acmeId}/finalize":  true,
	"POST /mdm/v1/service-ca/acme/cert/{acmeId}":            true,
	"GET /mdm/v1/service-ca/scep":                           true,
	"POST /mdm/v1/service-ca/scep":                          true,
	"GET /mdm/v1/scep":                                      true,
	"POST /mdm/v1/scep":                                     true,
	"GET /.well-known/com.apple.remotemanagement":           true,
	"GET /mdm/v1/account-driven/authenticate/{reference}":   true,
	"GET /mdm/v1/account-driven/employee/callback":          true,
	"POST /mdm/v1/account-driven/enrol":                     true,
	"GET /mdm/v1/ade/auth":                                  true,
	"GET /mdm/v1/ade/auth/callback":                         true,
	"POST /mdm/v1/ade/enroll":                               true,
	"POST /mdm/v1/watch/enrol":                              true,
	"GET " + enrol.PlatformSSOStartPattern:                  true,
	"GET /mdm/v1/ade/psso/callback":                         true,
	"GET /mdm/v1/applications/{manifestId}/manifest":        true,
	"GET /mdm/v1/service-ca/issuers/{issuerId}/crl":         true,
	"GET /mdm/v1/service-ca/issuers/{issuerId}/certificate": true,
}

// deviceGateTestIssuer is a canonical issuing CA id for the service CA paths.
const deviceGateTestIssuer = "8a3c9d4e-1f2b-4c5d-9e6f-7a8b9c0d1e2f"

// deviceGateProbe is the full composed router as far as route matching goes,
// but records whether the gate delegated a request instead of running the
// placeholder handlers.
type deviceGateProbe struct {
	routes  chi.Routes
	reached bool
}

func (probe *deviceGateProbe) Routes() []chi.Route { return probe.routes.Routes() }

func (probe *deviceGateProbe) Middlewares() chi.Middlewares { return probe.routes.Middlewares() }

func (probe *deviceGateProbe) Match(rctx *chi.Context, method, path string) bool {
	return probe.routes.Match(rctx, method, path)
}

func (probe *deviceGateProbe) Find(rctx *chi.Context, method, path string) string {
	return probe.routes.Find(rctx, method, path)
}

func (probe *deviceGateProbe) ServeHTTP(writer http.ResponseWriter, _ *http.Request) {
	probe.reached = true
	writer.WriteHeader(http.StatusTeapot)
}

// deviceGateClosedHosts are Host values that must be treated as the device
// host: any spelling that contains the device hostname after percent-decoding
// and lower-casing, plus anything that fails to percent-decode.
var deviceGateClosedHosts = []string{
	"stage.example", "STAGE.Example", "stage.example:443", "Stage.Example:8443", "stage.example.",
	"stage.example:abc", "stage.example::", "stage.example:443:1", "stage.example.:x", "STAGE.EXAMPLE:-1", "stage.example:",
	"[stage.example]", "[stage.example]:443", "stage%2Eexample", "stage%2eexample:443", "stage.example..",
	"x.stage.example", "evil.stage.example", "stage.example.evil", "stage%zz",
}

// deviceGatePassThroughHosts never contain the device hostname and reach the
// full router unchanged.
var deviceGatePassThroughHosts = []string{
	"control.example.test", "control.example.test:443", "assets.example.test", "other.example", "stage-example",
	"[2001:db8::1]:443", "[::1]", "192.0.2.1:443", "",
}

var deviceGateParameter = regexp.MustCompile(`\{[^}]+\}`)

func deviceGateConcretePath(route string) string {
	path := strings.ReplaceAll(route, "{acmeId}", deviceGateTestIssuer)
	path = strings.ReplaceAll(path, "{manifestId}", deviceGateTestManifest)
	path = strings.ReplaceAll(path, "{issuerId}", deviceGateTestIssuer)
	path = strings.ReplaceAll(path, "{reference}", strings.Repeat("A", 43))
	path = strings.ReplaceAll(path, "/app/v1/notices/{id}", "/app/v1/notices/"+deviceGateUUID)
	path = deviceGateParameter.ReplaceAllString(path, "probe")
	if strings.HasSuffix(path, "/*") {
		path = strings.TrimSuffix(path, "*") + "probe"
	}
	return path
}

func deviceGateRequest(method, target, host string) *http.Request {
	request := httptest.NewRequest(method, "http://placeholder.invalid"+target, nil)
	request.Host = host
	return request
}

func newDeviceGateProbe(t *testing.T, boundAgentOrigin string) (*deviceGateProbe, http.Handler) {
	t.Helper()
	composed := composeFullManifestRouter(t, fullManifestRouterConfig(t))
	routes, ok := composed.(chi.Routes)
	if !ok {
		t.Fatalf("composed router is %T, not chi.Routes", composed)
	}
	probe := &deviceGateProbe{routes: routes}
	gated, err := ComposeDeviceHostGate(probe, deviceGateTestOrigin, boundAgentOrigin)
	if err != nil {
		t.Fatal(err)
	}
	return probe, gated
}

func assertDeviceGateClosed(t *testing.T, gated http.Handler, probe *deviceGateProbe, request *http.Request) {
	t.Helper()
	probe.reached = false
	response := httptest.NewRecorder()
	gated.ServeHTTP(response, request)
	if probe.reached || response.Code != http.StatusNotFound || response.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("%s %s Host=%q: reached=%t status=%d cache=%q, want closed 404 no-store", request.Method, request.URL.RequestURI(), request.Host, probe.reached, response.Code, response.Header().Get("Cache-Control"))
	}
}

func assertDeviceGateDelegated(t *testing.T, gated http.Handler, probe *deviceGateProbe, request *http.Request) {
	t.Helper()
	probe.reached = false
	response := httptest.NewRecorder()
	gated.ServeHTTP(response, request)
	if !probe.reached || response.Code != http.StatusTeapot {
		t.Errorf("%s %s Host=%q: reached=%t status=%d, want delegated to the router", request.Method, request.URL.RequestURI(), request.Host, probe.reached, response.Code)
	}
}

// Every route the full router mounts is walked. On the device host only the
// D-L200-08 allowlist reaches the router; every other mounted route is closed
// 404 no-store. On any other host every route reaches the router unchanged.
func TestDeviceHostGateServesOnlyTheDeviceAllowlistOnTheDeviceHost(t *testing.T) {
	t.Parallel()
	walked := walkFullRouter(t)
	for key := range deviceGateAllowlist {
		if !walked[key] {
			t.Errorf("allowlisted device route %q is not mounted by the full router", key)
		}
	}
	probe, gated := newDeviceGateProbe(t, "")
	for _, path := range []string{enrol.PlatformSSOAuthenticatePath + strings.Repeat("A", 43), "/mdm/v1/ade/psso/callback"} {
		for _, method := range []string{http.MethodHead, http.MethodPost} {
			request := deviceGateRequest(method, path, strings.TrimPrefix(deviceGateTestOrigin, "https://"))
			if probe.routes.Match(chi.NewRouteContext(), method, path) || deviceHostRouteAllowed(request) {
				t.Errorf("router or allowlist admits Platform SSO path %s %q", method, path)
			}
			assertDeviceGateClosed(t, gated, probe, request)
		}
	}
	keys := make([]string, 0, len(walked))
	for key := range walked {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	allowed := 0
	for _, key := range keys {
		method, route, _ := strings.Cut(key, " ")
		methods := []string{method}
		if method == "ANY" {
			methods = []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete}
		}
		path := deviceGateConcretePath(route)
		for _, concrete := range methods {
			for _, host := range deviceGateClosedHosts {
				request := deviceGateRequest(concrete, path, host)
				if deviceGateAllowlist[key] {
					assertDeviceGateDelegated(t, gated, probe, request)
				} else {
					assertDeviceGateClosed(t, gated, probe, request)
				}
			}
			for _, host := range deviceGatePassThroughHosts {
				assertDeviceGateDelegated(t, gated, probe, deviceGateRequest(concrete, path, host))
			}
		}
		if deviceGateAllowlist[key] {
			allowed++
		}
	}
	if allowed != len(deviceGateAllowlist) {
		t.Fatalf("delegated %d allowlisted routes on the device host, want %d", allowed, len(deviceGateAllowlist))
	}
}

// Paths outside the manifest (SPA, setup, health, discovery, asset and
// profile delivery) and near misses of the allowlist are closed on the device
// host.
func TestDeviceHostGateClosesEverythingElseOnTheDeviceHost(t *testing.T) {
	t.Parallel()
	probe, gated := newDeviceGateProbe(t, "")
	for _, target := range []struct{ method, path string }{
		{http.MethodGet, "/"},
		{http.MethodGet, "/index.html"},
		{http.MethodGet, "/devices"},
		{http.MethodGet, "/login"},
		{http.MethodGet, "/setup"},
		{http.MethodGet, "/assets/app.js"},
		{http.MethodGet, "/healthz"},
		{http.MethodGet, "/readyz"},
		{http.MethodGet, "/openapi.json"},
		{http.MethodGet, "/MDMServiceConfig"},
		{http.MethodPost, "/api/v1/development/session"},
		{http.MethodGet, "/api/v1/system/nodes"},
		{http.MethodGet, "/mdm/v1/assets/probe"},
		{http.MethodGet, "/mdm/v1/profiles/probe"},
		{http.MethodPost, "/agent/v1/policy/trust-bootstrap"},
		{http.MethodGet, "/mdm/v1/checkin"},
		{http.MethodPost, "/mdm/v1/checkin"},
		{http.MethodHead, "/mdm/v1/scep"},
		{http.MethodOptions, "/mdm/v1/connect"},
		{http.MethodGet, "/mdm/v1/ade/enroll"},
		{http.MethodPut, "/mdm/v1/checkin/"},
		{http.MethodPut, "/mdm/v1/Checkin"},
		{http.MethodPut, "//mdm/v1/checkin"},
		{http.MethodPut, "/mdm/v1/./checkin"},
		{http.MethodPut, "/mdm/v1/check%69n"},
		{http.MethodPut, "/mdm/v1/checkin%2f"},
		{http.MethodGet, "/mdm/v1/applications/" + strings.ToUpper(deviceGateTestManifest) + "/manifest"},
		{http.MethodGet, "/mdm/v1/applications/" + deviceGateTestManifest[:31] + "/manifest"},
		{http.MethodGet, "/mdm/v1/applications/" + deviceGateTestManifest + "0/manifest"},
		{http.MethodGet, "/mdm/v1/applications/" + deviceGateTestManifest[:31] + "g/manifest"},
		{http.MethodGet, "/mdm/v1/applications/" + deviceGateTestManifest + "/manifest/"},
		{http.MethodGet, "/mdm/v1/applications/../applications/" + deviceGateTestManifest + "/manifest"},
		{http.MethodPost, "/mdm/v1/applications/" + deviceGateTestManifest + "/manifest"},
	} {
		assertDeviceGateClosed(t, gated, probe, deviceGateRequest(target.method, target.path, "stage.example"))
	}
	// Query strings do not change the route: SCEP GetCACert carries one.
	assertDeviceGateDelegated(t, gated, probe, deviceGateRequest(http.MethodGet, "/mdm/v1/scep?operation=GetCACert", "stage.example"))
}

// With the real router and a console UI mounted, the SPA fallback answers on
// the public host but never on the device host, and an allowlisted route the
// router does not mount is closed rather than falling through to the SPA.
func TestDeviceHostGateNeverReachesTheSPAFallback(t *testing.T) {
	t.Parallel()
	uiReached := false
	ui := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		uiReached = true
		writer.WriteHeader(http.StatusOK)
	})
	routerConfig := fullManifestRouterConfig(t)
	routerConfig.UI = ui
	full := composeFullManifestRouter(t, routerConfig)
	minimal, err := NewRouter(RouterConfig{ReleaseVersion: "device-gate", Ready: manifestReady{}, UI: ui})
	if err != nil {
		t.Fatal(err)
	}
	for name, base := range map[string]http.Handler{"full": full, "without MDM": minimal} {
		gated, err := ComposeDeviceHostGate(base, deviceGateTestOrigin, "")
		if err != nil {
			t.Fatal(err)
		}
		uiReached = false
		response := httptest.NewRecorder()
		gated.ServeHTTP(response, deviceGateRequest(http.MethodGet, "/devices", "control.example.test"))
		if !uiReached || response.Code != http.StatusOK {
			t.Fatalf("%s: public host SPA status=%d reached=%t, want the console", name, response.Code, uiReached)
		}
		targets := []struct{ method, path string }{{http.MethodGet, "/"}, {http.MethodGet, "/devices"}, {http.MethodGet, "/setup"}}
		if name == "without MDM" {
			targets = append(targets, struct{ method, path string }{http.MethodPut, "/mdm/v1/checkin"}, struct{ method, path string }{http.MethodGet, "/mdm/v1/applications/" + deviceGateTestManifest + "/manifest"})
		}
		for _, target := range targets {
			uiReached = false
			response := httptest.NewRecorder()
			gated.ServeHTTP(response, deviceGateRequest(target.method, target.path, "stage.example"))
			if uiReached || response.Code != http.StatusNotFound || response.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s: device host %s %s status=%d cache=%q ui=%t, want closed 404 no-store", name, target.method, target.path, response.Code, response.Header().Get("Cache-Control"), uiReached)
			}
		}
	}
}

func TestComposeDeviceHostGateWithoutDeviceOriginIsTheRouter(t *testing.T) {
	t.Parallel()
	base := chi.NewRouter()
	composed, err := ComposeDeviceHostGate(base, "", "")
	if err != nil || composed != http.Handler(base) {
		t.Fatalf("absent device origin composed %T, %v; want the router itself", composed, err)
	}
	for _, origin := range []string{"http://stage.example", "https://", "https://stage.example/path", "https://user@stage.example", "https://stage.example?x=1", "stage.example", "https://[2001:db8::1]", "https://192.0.2.1", "https://[fe80::1%25en0]", "https://[stage.example]", "https://b%C3%BCcher.example", "https://bücher.example", "https://stage_devices.example"} {
		if _, err := ComposeDeviceHostGate(base, origin, ""); err == nil {
			t.Errorf("accepted device origin %q", origin)
		}
	}
	if _, err := ComposeDeviceHostGate(http.NotFoundHandler(), deviceGateTestOrigin, ""); err == nil {
		t.Error("accepted a base that cannot match routes")
	}
	if _, err := ComposeDeviceHostGate(nil, deviceGateTestOrigin, ""); err == nil {
		t.Error("accepted a nil base")
	}
}
