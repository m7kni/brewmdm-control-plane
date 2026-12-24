package httpapi

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"go.opentelemetry.io/otel/trace"
)

type pssoRouteObserver struct{ paths []string }

func (o *pssoRouteObserver) RequestStarted(ctx context.Context, _ obs.Method, path, _ string) (context.Context, trace.Span) {
	o.paths = append(o.paths, path)
	return ctx, trace.SpanFromContext(ctx)
}

func (*pssoRouteObserver) RequestCompleted(context.Context, obs.RequestEvent) {}

func TestADEPlatformSSORoutesOnDeviceOrigin(t *testing.T) {
	t.Parallel()
	const origin = "https://devices.example.test"
	const consoleOrigin = "https://console.example.test"
	if enrol.PlatformSSOAuthenticatePath != "/mdm/v1/ade/psso/authenticate/" || oidc.PlatformSSOCallbackPath != "/mdm/v1/ade/psso/callback" {
		t.Fatal("Platform SSO browser paths changed")
	}
	reference := strings.Repeat("A", 43)
	start := enrol.PlatformSSOAuthenticatePath + reference
	callback := oidc.PlatformSSOCallbackPath + "?code=synthetic-authorization-code&state=synthetic-state"
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	observer := new(pssoRouteObserver)
	// The continuation leaves in the callback's redirect and returns as the
	// Mac's bearer on its next MachineInfo post.
	const continuation = "synthetic-enrolment-continuation"
	other := http.NotFoundHandler()
	status := func(code int) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
	}
	config := &MDMRoutesConfig{ADE: other, CheckIn: other, Connect: other, SCEP: other,
		ADEWeb: status(http.StatusAccepted), ADEPlatformSSOStart: status(http.StatusSeeOther),
		ADEPlatformSSOCallback: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "apple-remotemanagement-user-login://authentication-results?access-token="+continuation)
			w.WriteHeader(http.StatusPermanentRedirect)
		})}
	observation := DeviceHostGateObservability{Logger: logger, Observe: observer}
	newGate := func(mdm *MDMRoutesConfig) (http.Handler, chi.Routes) {
		t.Helper()
		router, err := NewRouter(RouterConfig{ReleaseVersion: "test", Ready: manifestReady{}, MDM: mdm, Logger: logger, Observe: observer})
		if err != nil {
			t.Fatal(err)
		}
		observed, err := ObserveHTTPRoutes(router, observation)
		if err != nil {
			t.Fatal(err)
		}
		gate, err := ComposeDeviceHostGate(observed, origin, "", observation)
		if err != nil {
			t.Fatal(err)
		}
		routes, ok := router.(chi.Routes)
		if !ok {
			t.Fatalf("production router is %T, not chi.Routes", router)
		}
		return gate, routes
	}
	run := func(h http.Handler, method, path string, want int) {
		t.Helper()
		r := httptest.NewRequest(method, origin+path, nil)
		w := httptest.NewRecorder()
		before := len(observer.paths)
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("device request: status=%d want=%d", w.Code, want)
		}
		if want == http.StatusNotFound && (len(observer.paths) != before+1 || observer.paths[before] != deviceHostRefusedRoute) {
			t.Error("device refusal did not emit exactly one closed start route")
		}
	}
	assertNotInOpenAPI := func(h http.Handler) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, consoleOrigin+"/api/v1/openapi.json", nil))
		if w.Code != http.StatusOK || bytes.Contains(w.Body.Bytes(), []byte("/mdm/v1/ade/psso")) {
			t.Fatal("OpenAPI must not describe the device browser routes")
		}
	}
	gate, _ := newGate(config)
	run(gate, http.MethodGet, start, http.StatusSeeOther)
	run(gate, http.MethodGet, callback, http.StatusPermanentRedirect)
	for _, target := range []string{"/mdm/v1/ade/auth", "/mdm/v1/ade/auth/callback?code=synthetic-authorization-code&state=synthetic-state"} {
		run(gate, http.MethodGet, target, http.StatusAccepted)
		run(gate, http.MethodPost, target, http.StatusNotFound)
	}
	assertNotInOpenAPI(gate)
	enrolment := httptest.NewRequest(http.MethodPost, origin+"/mdm/v1/ade/enroll", strings.NewReader("synthetic-machine-info"))
	enrolment.Header.Set("Authorization", "Bearer "+continuation)
	gate.ServeHTTP(httptest.NewRecorder(), enrolment)
	if !strings.Contains(logs.String(), "/mdm/v1/ade/enroll") {
		t.Fatal("the enrolment post carrying a continuation was not logged by its route")
	}
	for _, target := range []struct{ method, path string }{
		{http.MethodGet, enrol.PlatformSSOAuthenticatePath},
		{http.MethodGet, strings.TrimSuffix(enrol.PlatformSSOAuthenticatePath, "/")},
		{http.MethodGet, "/mdm/v1/ade/psso/" + reference},
		{http.MethodGet, start + "/"},
		{http.MethodGet, start + "?unexpected=value"},
		{http.MethodGet, enrol.PlatformSSOAuthenticatePath + "%41" + reference[1:]},
		{http.MethodPost, start},
		{http.MethodHead, start},
		{http.MethodGet, oidc.PlatformSSOCallbackPath + "/"},
		{http.MethodPost, callback},
		{http.MethodHead, callback},
		{http.MethodGet, "/api/v1/oidc/callback"},
	} {
		run(gate, target.method, target.path, http.StatusNotFound)
	}
	for _, disabled := range []*MDMRoutesConfig{nil, {CheckIn: other, Connect: other, SCEP: other}, {ADE: other, CheckIn: other, Connect: other, SCEP: other}} {
		closed, routes := newGate(disabled)
		for _, path := range []string{start, oidc.PlatformSSOCallbackPath} {
			for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
				if routes.Match(chi.NewRouteContext(), method, path) {
					t.Fatal("router without Platform SSO matched a browser route")
				}
				run(closed, method, path, http.StatusNotFound)
			}
		}
		run(closed, http.MethodGet, callback, http.StatusNotFound)
		assertNotInOpenAPI(closed)
	}
	if !strings.Contains(logs.String(), enrol.PlatformSSOStartPattern) || len(observer.paths) < 2 || observer.paths[0] != enrol.PlatformSSOStartPattern || observer.paths[1] != oidc.PlatformSSOCallbackPath {
		t.Fatal("browser routes were not attributed to the redacted templates")
	}
	for _, secret := range []string{reference, "synthetic-authorization-code", "synthetic-state", continuation} {
		if strings.Contains(logs.String(), secret) || strings.Contains(strings.Join(observer.paths, "\n"), secret) {
			t.Fatal("browser request material escaped to telemetry")
		}
	}
}
