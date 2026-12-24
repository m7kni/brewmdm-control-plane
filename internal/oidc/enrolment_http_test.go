package oidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// enrolmentAuthenticationStub is an active provider service with the enrolment
// half.
type enrolmentAuthenticationStub struct {
	httpAuthenticationStub
	beginEnrolment AuthorizationRequest
	session        EnrolmentSession
	enrolErr       error
	completions    int
	cancellations  int
}

func (stub *enrolmentAuthenticationStub) BeginEnrolment(context.Context) (AuthorizationRequest, error) {
	return stub.beginEnrolment, stub.enrolErr
}
func (stub *enrolmentAuthenticationStub) CompleteEnrolment(_ context.Context, state, code, correlation string, _ EnrolmentSignIns) (EnrolmentSession, error) {
	stub.completions++
	stub.state, stub.code, stub.correlation = state, code, correlation
	return stub.session, stub.enrolErr
}

func (stub *enrolmentAuthenticationStub) CancelEnrolment(_ context.Context, state, correlation string, _ EnrolmentSignIns) error {
	stub.cancellations++
	stub.state, stub.correlation = state, correlation
	return stub.enrolErr
}

type enrolmentFactoryStub struct{ authentication *enrolmentAuthenticationStub }

func (factory enrolmentFactoryStub) SignInConfigured(context.Context) (bool, error) { return true, nil }
func (factory enrolmentFactoryStub) Active(context.Context) (HTTPAuthentication, error) {
	return factory.authentication, nil
}

type closableEnrolment struct {
	enrolmentRecorder
	open bool
}

func (recorder *closableEnrolment) EnrolmentOpen(context.Context) (bool, error) {
	return recorder.open, nil
}

func enrolmentRoutes(t *testing.T, authentication *enrolmentAuthenticationStub, open bool) http.Handler {
	t.Helper()
	routes, err := NewEnrolmentHTTP(enrolmentFactoryStub{authentication}, &closableEnrolment{open: open})
	if err != nil {
		t.Fatal(err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/user-enrolment/sign-in" {
			routes.Start(w, r)
		} else {
			routes.Callback(w, r)
		}
	})
}

func TestHTTPEnrolmentStartHoldsItsOwnCookieAndHonoursAClosedPage(t *testing.T) {
	t.Parallel()
	start := func(open bool) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/user-enrolment/sign-in", nil)
		setNavigationRequest(request, "same-origin")
		response := httptest.NewRecorder()
		enrolmentRoutes(t, &enrolmentAuthenticationStub{beginEnrolment: AuthorizationRequest{URL: "https://issuer.test/authorize?state=enrol-state", BrowserCorrelation: "enrol-correlation"}}, open).ServeHTTP(response, request)
		return response
	}
	response := start(true)
	cookies := response.Result().Cookies()
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "https://issuer.test/authorize?state=enrol-state" || len(cookies) != 1 ||
		cookies[0].Name != enrolmentCookieName("enrol-state") || cookies[0].Value != "enrol-correlation" || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("start = %d %q %v", response.Code, response.Header().Get("Location"), cookies)
	}
	closed := start(false)
	if closed.Header().Get("Location") != EnrolmentPagePath+"?result=refused" || len(closed.Result().Cookies()) != 0 {
		t.Fatalf("closed start = %q %v", closed.Header().Get("Location"), closed.Result().Cookies())
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/user-enrolment/sign-in", nil)
	setNavigationRequest(request, "cross-site")
	crossSite := httptest.NewRecorder()
	enrolmentRoutes(t, &enrolmentAuthenticationStub{}, true).ServeHTTP(crossSite, request)
	if crossSite.Code != http.StatusBadRequest {
		t.Fatalf("cross-site start = %d", crossSite.Code)
	}
}

// The callback opens only the page's session, and only for a person it admits.
func TestHTTPEnrolmentCallbackOpensOnlyThePageSession(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, query string
		session     EnrolmentSession
		err         error
		outcome     EnrolmentOutcome
		completions int
	}{
		{"admitted", "state=enrol-state&code=c", EnrolmentSession{Token: "page-session", ExpiresAt: time.Now().Add(time.Hour)}, nil, EnrolmentSignedIn, 1},
		{"refused", "state=enrol-state&code=c", EnrolmentSession{}, nil, EnrolmentRefused, 1},
		{"failed", "state=enrol-state&code=c", EnrolmentSession{Token: "leaked"}, ErrUnavailable, EnrolmentFailed, 1},
		{"cancelled", "state=enrol-state&error=access_denied", EnrolmentSession{}, nil, EnrolmentCancelled, 0},
		{"no code", "state=enrol-state", EnrolmentSession{}, nil, EnrolmentFailed, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			stub := &enrolmentAuthenticationStub{session: test.session, enrolErr: test.err}
			request := httptest.NewRequest(http.MethodGet, EnrolmentCallbackPath+"?"+test.query, nil)
			setNavigationRequest(request, "cross-site")
			request.AddCookie(&http.Cookie{Name: enrolmentCookieName("enrol-state"), Value: "enrol-correlation"}) // #nosec G124 -- request Cookie headers contain only name and value.
			response := httptest.NewRecorder()
			enrolmentRoutes(t, stub, true).ServeHTTP(response, request)
			if response.Code != http.StatusSeeOther || response.Header().Get("Location") != EnrolmentPagePath+"?result="+string(test.outcome) ||
				response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" {
				t.Fatalf("callback = %d %q", response.Code, response.Header().Get("Location"))
			}
			if stub.completions != test.completions || stub.completeCalls != 0 || stub.stepUpCompleteCalls != 0 || test.completions == 1 && stub.correlation != "enrol-correlation" {
				t.Fatalf("completions=%d sign-ins=%d step-ups=%d correlation=%q", stub.completions, stub.completeCalls, stub.stepUpCompleteCalls, stub.correlation)
			}
			if (stub.cancellations == 1) != (test.outcome == EnrolmentCancelled) {
				t.Fatalf("cancellations = %d for %s", stub.cancellations, test.outcome)
			}
			opened := false
			for _, cookie := range response.Result().Cookies() {
				switch {
				case cookie.Name == EnrolmentSessionCookie:
					opened = cookie.Value == "page-session" && cookie.HttpOnly && cookie.Secure && cookie.SameSite == http.SameSiteLaxMode
				case !strings.HasPrefix(cookie.Name, enrolmentCookiePrefix):
					t.Errorf("callback set cookie %s", cookie.Name)
				}
			}
			if opened != (test.outcome == EnrolmentSignedIn) {
				t.Errorf("page session opened = %v", opened)
			}
		})
	}
}

// A callback without this attempt's cookie cannot fall through to another ceremony.
func TestHTTPEnrolmentCallbackNeedsItsOwnAttemptCookie(t *testing.T) {
	t.Parallel()
	stub := &enrolmentAuthenticationStub{}
	request := httptest.NewRequest(http.MethodGet, EnrolmentCallbackPath+"?state=other-state&code=c", nil)
	setNavigationRequest(request, "cross-site")
	request.AddCookie(&http.Cookie{Name: enrolmentCookieName("enrol-state"), Value: "enrol-correlation"}) // #nosec G124 -- request Cookie headers contain only name and value.
	response := httptest.NewRecorder()
	enrolmentRoutes(t, stub, true).ServeHTTP(response, request)
	if stub.completions != 0 || response.Code != http.StatusUnauthorized {
		t.Fatalf("callback = %d completions=%d", response.Code, stub.completions)
	}
}
