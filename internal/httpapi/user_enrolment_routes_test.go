package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
	"github.com/m7kni/brewmdm-control-plane/internal/userenrol"
)

type userEnrolmentStub struct {
	state userenrol.State
	err   error
	calls []string
	token string
}

func (stub *userEnrolmentStub) record(call, token string) error {
	stub.calls, stub.token = append(stub.calls, call), token
	return stub.err
}
func (stub *userEnrolmentStub) Read(_ context.Context, token string) (userenrol.State, error) {
	return stub.state, stub.record("read", token)
}
func (stub *userEnrolmentStub) IssueProfile(_ context.Context, token string) ([]byte, error) {
	return []byte("profile"), stub.record("profile", token)
}
func (stub *userEnrolmentStub) IssueAgentSetup(_ context.Context, token string) ([]byte, error) {
	return []byte("setup"), stub.record("agent-setup", token)
}
func (stub *userEnrolmentStub) OpenAgentPackage(_ context.Context, token string) (update.PackageDownload, error) {
	return update.PackageDownload{Body: io.NopCloser(strings.NewReader("package")), Size: 7}, stub.record("agent-package", token)
}
func (stub *userEnrolmentStub) SignOut(_ context.Context, token string) error {
	return stub.record("sign-out", token)
}

func userEnrolmentRouter(t *testing.T, stub *userEnrolmentStub) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := MountUserEnrolmentRoutes(router, UserEnrolmentRoutesConfig{Service: stub, ExpectedOrigin: "https://console.example.test", Ceremony: &oidc.EnrolmentHTTP{}}); err != nil {
		t.Fatal(err)
	}
	return router
}

func userEnrolmentRequest(method, path string) *http.Request {
	request := httptest.NewRequest(method, path, http.NoBody)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if method == http.MethodPost {
		request.Header.Set("Origin", "https://console.example.test")
	}
	request.AddCookie(&http.Cookie{Name: oidc.EnrolmentSessionCookie, Value: "page-session"}) // #nosec G124 -- request Cookie headers contain only name and value.
	return request
}

func TestUserEnrolmentDownloadsCarryThePageSession(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]struct{ method, call, body, contentType, name string }{
		"/api/v1/user-enrolment/profile":       {http.MethodPost, "profile", "profile", "application/x-apple-aspen-config", "BrewMDM-Enrolment.mobileconfig"},
		"/api/v1/user-enrolment/agent-setup":   {http.MethodPost, "agent-setup", "setup", "text/x-shellscript", userenrol.AgentSetupName},
		"/api/v1/user-enrolment/agent-package": {http.MethodGet, "agent-package", "package", "application/octet-stream", userenrol.AgentPackageName},
	} {
		stub := &userEnrolmentStub{}
		response := httptest.NewRecorder()
		userEnrolmentRouter(t, stub).ServeHTTP(response, userEnrolmentRequest(want.method, path))
		header := response.Header()
		if response.Code != http.StatusOK || response.Body.String() != want.body || header.Get("Content-Type") != want.contentType || header.Get("Cache-Control") != "no-store" ||
			header.Get("Content-Disposition") != `attachment; filename="`+want.name+`"` || header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s = %d %q %v", path, response.Code, response.Body.String(), header)
		}
		if len(stub.calls) != 1 || stub.calls[0] != want.call || stub.token != "page-session" {
			t.Errorf("%s calls = %v token %q", path, stub.calls, stub.token)
		}
	}
}

// The page session is SameSite=Lax, so nothing another site can send spends it.
func TestUserEnrolmentRefusesARequestThePageDidNotMake(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/api/v1/user-enrolment/profile", "/api/v1/user-enrolment/agent-setup", "/api/v1/user-enrolment/sign-out"} {
		for name, change := range map[string]func(*http.Request){
			"no origin":       func(request *http.Request) { request.Header.Del("Origin") },
			"another origin":  func(request *http.Request) { request.Header.Set("Origin", "https://other.example.test") },
			"cross-site":      func(request *http.Request) { request.Header.Set("Sec-Fetch-Site", "cross-site") },
			"same-site":       func(request *http.Request) { request.Header.Set("Sec-Fetch-Site", "same-site") },
			"form navigation": func(request *http.Request) { request.Header.Set("Sec-Fetch-Mode", "navigate") },
			"query":           func(request *http.Request) { request.URL.RawQuery = "x=1" },
			"body": func(request *http.Request) {
				request.Body, request.ContentLength = io.NopCloser(strings.NewReader("x")), 1
			},
		} {
			stub := &userEnrolmentStub{}
			request := userEnrolmentRequest(http.MethodPost, path)
			change(request)
			response := httptest.NewRecorder()
			userEnrolmentRouter(t, stub).ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || len(stub.calls) != 0 {
				t.Errorf("%s %s = %d calls %v", path, name, response.Code, stub.calls)
			}
		}
	}
	stub := &userEnrolmentStub{}
	request := userEnrolmentRequest(http.MethodGet, "/api/v1/user-enrolment/agent-package")
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	response := httptest.NewRecorder()
	userEnrolmentRouter(t, stub).ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || len(stub.calls) != 0 {
		t.Errorf("cross-site package = %d calls %v", response.Code, stub.calls)
	}
}

func TestUserEnrolmentFailuresAreClosed(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		err    error
		status int
	}{
		{userenrol.ErrSignedOut, http.StatusUnauthorized}, {userenrol.ErrRefused, http.StatusForbidden}, {userenrol.ErrNotOffered, http.StatusNotFound},
		{userenrol.ErrAlreadyIssued, http.StatusConflict}, {userenrol.ErrUnavailable, http.StatusServiceUnavailable}, {errors.New("database detail"), http.StatusServiceUnavailable},
	} {
		for path, method := range map[string]string{"/api/v1/user-enrolment/profile": http.MethodPost, "/api/v1/user-enrolment/agent-package": http.MethodGet} {
			response := httptest.NewRecorder()
			userEnrolmentRouter(t, &userEnrolmentStub{err: test.err}).ServeHTTP(response, userEnrolmentRequest(method, path))
			if response.Code != test.status || strings.Contains(response.Body.String(), "database detail") || strings.Contains(response.Body.String(), "profile") || response.Header().Get("Content-Disposition") != "" {
				t.Errorf("%s %v = %d %q", path, test.err, response.Code, response.Body.String())
			}
		}
	}
}

func TestUserEnrolmentPageReadsOnlyTheSignedInOrganisation(t *testing.T) {
	t.Parallel()
	expires := time.Date(2031, 2, 3, 4, 5, 6, 0, time.UTC)
	stub := &userEnrolmentStub{state: userenrol.State{Open: true, Organisation: runtimesettings.Organisation{DisplayName: "Example", SupportEmail: "help@example.test"}, SignedIn: true, ExpiresAt: expires, Agent: userenrol.Offer{Offered: true}, AgentVersion: "1.2.3"}}
	response := httptest.NewRecorder()
	userEnrolmentRouter(t, stub).ServeHTTP(response, userEnrolmentRequest(http.MethodGet, "/api/v1/user-enrolment"))
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || response.Code != http.StatusOK {
		t.Fatalf("read = %d %s %v", response.Code, response.Body.String(), err)
	}
	organisation, _ := body["organisation"].(map[string]any)
	if body["open"] != true || body["signedIn"] != true || body["expiresAt"] != "2031-02-03T04:05:06Z" || body["agentVersion"] != "1.2.3" || organisation["displayName"] != "Example" || organisation["supportEmail"] != "help@example.test" {
		t.Fatalf("page = %v", body)
	}
	// A source that has not admitted a session cannot send any saved fields.
	stub.state.SignedIn = false
	anonymous := httptest.NewRecorder()
	userEnrolmentRouter(t, stub).ServeHTTP(anonymous, userEnrolmentRequest(http.MethodGet, "/api/v1/user-enrolment"))
	if anonymous.Code != http.StatusOK || strings.Contains(anonymous.Body.String(), "help@example.test") || strings.Contains(anonymous.Body.String(), "Example") || strings.Contains(anonymous.Body.String(), "1.2.3") {
		t.Fatalf("signed-out page = %d %s", anonymous.Code, anonymous.Body.String())
	}
	// Two cookies of the name are nobody's session.
	request := userEnrolmentRequest(http.MethodGet, "/api/v1/user-enrolment")
	request.AddCookie(&http.Cookie{Name: oidc.EnrolmentSessionCookie, Value: "planted"}) // #nosec G124 -- request Cookie headers contain only name and value.
	userEnrolmentRouter(t, stub).ServeHTTP(httptest.NewRecorder(), request)
	if stub.token != "" {
		t.Fatalf("ambiguous cookie used as %q", stub.token)
	}
}

func TestUserEnrolmentIsAdvertisedWithItsServingRoutes(t *testing.T) {
	t.Parallel()
	router := composeFullManifestRouter(t, oidcOnlyManifestConfig(t))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://console.example.test/api/v1/openapi.json", nil))
	for _, route := range []string{`"/api/v1/user-enrolment/sign-in"`, `"/api/v1/user-enrolment/callback"`} {
		if response.Code != http.StatusOK || !bytes.Contains(response.Body.Bytes(), []byte(route)) {
			t.Errorf("production OpenAPI did not advertise %s (status %d)", route, response.Code)
		}
	}
}

func TestUserEnrolmentSignOutClearsItsCookie(t *testing.T) {
	t.Parallel()
	stub := &userEnrolmentStub{}
	response := httptest.NewRecorder()
	userEnrolmentRouter(t, stub).ServeHTTP(response, userEnrolmentRequest(http.MethodPost, "/api/v1/user-enrolment/sign-out"))
	cookies := response.Result().Cookies()
	if response.Code != http.StatusNoContent || len(stub.calls) != 1 || len(cookies) != 1 || cookies[0].Name != oidc.EnrolmentSessionCookie || cookies[0].MaxAge >= 0 || !cookies[0].HttpOnly || !cookies[0].Secure {
		t.Fatalf("sign-out = %d %v %v", response.Code, stub.calls, cookies)
	}
}
