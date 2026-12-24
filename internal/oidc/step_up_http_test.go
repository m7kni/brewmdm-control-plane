package oidc

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-protocol/go/wave4auth"
)

const stepUpTestSession = "11111111-1111-4111-8111-111111111111"
const stepUpTestAttempt = "33333333-3333-4333-8333-333333333333"

func TestHTTPStepUpStartBindsTheSignedInSessionAndAnswersTheAuthorizationURL(t *testing.T) {
	t.Parallel()
	const authorizationURL = "https://issuer.example.test/authorize?prompt=login&max_age=0&state=start-state"
	authentication := &httpAuthenticationFactoryStub{authentication: httpAuthenticationStub{stepUpBegin: AuthorizationRequest{
		URL: authorizationURL, BrowserCorrelation: "step-up-correlation", AttemptRef: uuid.MustParse(stepUpTestAttempt),
	}}}
	routes := testHTTPRoutes(t, &httpConfigurationStub{}, authentication)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/session/step-up/identity-provider/start", strings.NewReader(`{"returnNonce":"return-nonce-0123456789ab"}`))
	setOwnerBrowserRequest(request)
	response := httptest.NewRecorder()
	routes.ServeHTTP(response, request)

	var answer map[string]string
	if err := json.Unmarshal(response.Body.Bytes(), &answer); response.Code != http.StatusOK || err != nil || len(answer) != 2 || answer["authorizationUrl"] != authorizationURL || answer["attemptRef"] != stepUpTestAttempt {
		t.Fatalf("start = %d %q", response.Code, response.Body.String())
	}
	if authentication.authentication.stepUpSession.String() != stepUpTestSession || authentication.authentication.stepUpUser.String() != "22222222-2222-4222-8222-222222222222" {
		t.Fatalf("step-up bound to session %s user %s", authentication.authentication.stepUpSession, authentication.authentication.stepUpUser)
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != stepUpCookieName("start-state") || cookies[0].Value != stepUpTestSession+".step-up-correlation.return-nonce-0123456789ab" ||
		!cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Path != "/" ||
		cookies[0].MaxAge != int(wave4auth.OIDCV1AuthorizationAttemptLifetimeSeconds) {
		t.Fatalf("step-up cookie = %#v", cookies)
	}
}

func TestHTTPStepUpStartRefusesAPasskeySessionAndAMissingSession(t *testing.T) {
	t.Parallel()
	authentication := &httpAuthenticationFactoryStub{authentication: httpAuthenticationStub{stepUpBeginErr: ErrStepUpNotSSO}}
	routes := testHTTPRoutes(t, &httpConfigurationStub{}, authentication)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/session/step-up/identity-provider/start", strings.NewReader("{}"))
	setOwnerBrowserRequest(request)
	response := httptest.NewRecorder()
	routes.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "step-up-unavailable") || len(response.Result().Cookies()) != 0 {
		t.Fatalf("passkey-session start = %d %q cookies=%v", response.Code, response.Body.String(), response.Result().Cookies())
	}
	anonymous := httptest.NewRequest(http.MethodPost, "/api/v1/session/step-up/identity-provider/start", strings.NewReader("{}"))
	setOwnerBrowserRequest(anonymous)
	anonymous.Header.Del("X-CSRF-Token")
	refused := httptest.NewRecorder()
	routes.ServeHTTP(refused, anonymous)
	if refused.Code != http.StatusUnauthorized || len(refused.Result().Cookies()) != 0 {
		t.Fatalf("start without the CSRF pair = %d %q", refused.Code, refused.Body.String())
	}
}

func TestHTTPStepUpCancelReportsOnlyTheBoundOutcome(t *testing.T) {
	t.Parallel()
	for _, outcome := range []StepUpCancellation{StepUpCancellationConfirmed, StepUpAlreadySettled} {
		t.Run(string(outcome), func(t *testing.T) {
			stub := &httpAuthenticationFactoryStub{authentication: httpAuthenticationStub{stepUpCancelResult: outcome}}
			routes := testHTTPRoutes(t, &httpConfigurationStub{}, stub)
			request := httptest.NewRequest(http.MethodPost, "/api/v1/session/step-up/identity-provider/cancel", strings.NewReader(`{"attemptRef":"`+stepUpTestAttempt+`"}`))
			setOwnerBrowserRequest(request) // Only the normal session and CSRF cookies.
			response := httptest.NewRecorder()
			routes.ServeHTTP(response, request)
			var body map[string]StepUpCancellation
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || len(body) != 1 || body["outcome"] != outcome || len(response.Result().Cookies()) != 0 {
				t.Fatalf("cancel = %d %q", response.Code, response.Body.String())
			}
			if stub.authentication.stepUpSession.String() != stepUpTestSession || stub.authentication.stepUpCancelRef.String() != stepUpTestAttempt {
				t.Fatal("cancellation did not bind the authenticated session and selected attempt")
			}
		})
	}
}

func stepUpCallbackRequest(query string) *http.Request {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?"+query, nil)
	setNavigationRequest(request, "cross-site")
	request.AddCookie(&http.Cookie{Name: stepUpCookieName("step-up-state"), Value: stepUpTestSession + ".step-up-correlation.return-nonce-0123456789ab"}) // #nosec G124 -- request Cookie headers contain only name and value.
	return request
}

func TestHTTPStepUpCallbackCompletesTheStepUpAndNeverMintsASession(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name    string
		query   string
		err     error
		outcome StepUpOutcome
		calls   int
	}{
		{"confirmed", "state=step-up-state&code=step-up-code", nil, StepUpConfirmed, 1},
		{"provider without auth_time", "state=step-up-state&code=step-up-code", ErrStepUpAuthTimeMissing, StepUpAuthTimeMissing, 1},
		{"refused", "state=step-up-state&code=step-up-code", ErrUnavailable, StepUpFailed, 1},
		{"cancelled at the provider", "state=step-up-state&error=access_denied", nil, StepUpCancelled, 0},
		{"missing code", "state=step-up-state", nil, StepUpFailed, 0},
		{"cancelled with the step-up's own state only", "state=step-up-state&error=login_required", nil, StepUpCancelled, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			authentication := &httpAuthenticationFactoryStub{authentication: httpAuthenticationStub{stepUpCompleteErr: test.err}}
			routes := testHTTPRoutes(t, &httpConfigurationStub{}, authentication)
			response := httptest.NewRecorder()
			routes.ServeHTTP(response, stepUpCallbackRequest(test.query))
			want := StepUpCompletePath + "?" + url.Values{"result": {string(test.outcome)}, "nonce": {"return-nonce-0123456789ab"}}.Encode()
			if response.Code != http.StatusSeeOther || response.Header().Get("Location") != want || response.Header().Get("Referrer-Policy") != "no-referrer" {
				t.Fatalf("callback = %d location %q", response.Code, response.Header().Get("Location"))
			}
			stub := authentication.authentication
			if stub.stepUpCompleteCalls != test.calls || stub.completeCalls != 0 {
				t.Fatalf("step-up completions=%d sign-in completions=%d", stub.stepUpCompleteCalls, stub.completeCalls)
			}
			if test.calls == 1 && (stub.stepUpSession != uuid.MustParse(stepUpTestSession) || stub.state != "step-up-state" || stub.code != "step-up-code" || stub.correlation != "step-up-correlation") {
				t.Fatalf("completion bound to session=%s state=%q code=%q correlation=%q", stub.stepUpSession, stub.state, stub.code, stub.correlation)
			}
			cleared := false
			for _, cookie := range response.Result().Cookies() {
				if cookie.Name == "__Host-brewmdm-session" || cookie.Name == "__Host-brewmdm-csrf" {
					t.Fatalf("step-up callback set session cookie %s", cookie.Name)
				}
				if cookie.Name == stepUpCookieName("step-up-state") && cookie.MaxAge < 0 {
					cleared = true
				}
			}
			if !cleared {
				t.Fatal("step-up callback did not clear its cookie")
			}
		})
	}
}

func TestHTTPStepUpCallbackRefusesAForgedStepUpCookie(t *testing.T) {
	t.Parallel()
	authentication := &httpAuthenticationFactoryStub{}
	routes := testHTTPRoutes(t, &httpConfigurationStub{}, authentication)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state=s&code=c", nil)
	setNavigationRequest(request, "cross-site")
	request.AddCookie(&http.Cookie{Name: stepUpCookieName("s"), Value: "not-a-session.step-up-correlation"}) // #nosec G124 -- request Cookie headers contain only name and value.
	response := httptest.NewRecorder()
	routes.ServeHTTP(response, request)
	if response.Header().Get("Location") != StepUpCompletePath+"?result=failed" || authentication.authentication.stepUpCompleteCalls != 0 {
		t.Fatalf("forged cookie callback = %q, completions=%d", response.Header().Get("Location"), authentication.authentication.stepUpCompleteCalls)
	}
}

// An abandoned step-up leaves its cookie behind. A later sign-in, or an error
// callback for another attempt, names a different state, so it never reaches
// the step-up path: the sign-in completes and the abandoned cookie is left to
// expire.
func TestHTTPCallbackDispatchesByTheAttemptNotByCookiePresence(t *testing.T) {
	t.Parallel()
	authentication := &httpAuthenticationFactoryStub{authentication: httpAuthenticationStub{complete: GeneralSession{
		ID: uuid.MustParse("44444444-4444-4444-8444-444444444444"), UserID: uuid.MustParse("55555555-5555-4555-8555-555555555555"),
		SessionToken: bytes.Repeat([]byte{0x31}, 32), CSRFToken: bytes.Repeat([]byte{0x32}, 32),
		AbsoluteExpiresAt: fixtureSessionExpiry,
	}}}
	routes := testHTTPRoutes(t, &httpConfigurationStub{}, authentication)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state=sign-in-state&code=sign-in-code", nil)
	setNavigationRequest(request, "cross-site")
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-oidc-correlation", Value: "sign-in-correlation"})                                // #nosec G124 -- request Cookie headers contain only name and value.
	request.AddCookie(&http.Cookie{Name: stepUpCookieName("abandoned-step-up-state"), Value: stepUpTestSession + ".step-up-correlation"}) // #nosec G124 -- request Cookie headers contain only name and value.
	response := httptest.NewRecorder()
	routes.ServeHTTP(response, request)
	stub := authentication.authentication
	if stub.completeCalls != 1 || stub.stepUpCompleteCalls != 0 || stub.state != "sign-in-state" {
		t.Fatalf("sign-in completions=%d step-up completions=%d state=%q", stub.completeCalls, stub.stepUpCompleteCalls, stub.state)
	}
	if response.Code != http.StatusSeeOther || strings.HasPrefix(response.Header().Get("Location"), StepUpCompletePath) {
		t.Fatalf("sign-in callback = %d location %q", response.Code, response.Header().Get("Location"))
	}

	refused := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?state=other-state&error=access_denied", nil)
	setNavigationRequest(refused, "cross-site")
	refused.AddCookie(&http.Cookie{Name: stepUpCookieName("abandoned-step-up-state"), Value: stepUpTestSession + ".step-up-correlation"}) // #nosec G124 -- request Cookie headers contain only name and value.
	answer := httptest.NewRecorder()
	routes.ServeHTTP(answer, refused)
	if strings.HasPrefix(answer.Header().Get("Location"), StepUpCompletePath) {
		t.Fatalf("an error callback for another attempt was taken as the step-up: %q", answer.Header().Get("Location"))
	}
	for _, cookie := range answer.Result().Cookies() {
		if cookie.Name == stepUpCookieName("abandoned-step-up-state") {
			t.Fatal("an error callback for another attempt cleared the step-up cookie")
		}
	}
}

func TestHTTPStepUpStartRefusesAMalformedReturnNonce(t *testing.T) {
	t.Parallel()
	authentication := &httpAuthenticationFactoryStub{authentication: httpAuthenticationStub{stepUpBegin: AuthorizationRequest{
		URL: "https://issuer.example.test/authorize?state=start-state", BrowserCorrelation: "step-up-correlation",
	}}}
	routes := testHTTPRoutes(t, &httpConfigurationStub{}, authentication)
	for _, body := range []string{`{"returnNonce":"short"}`, `{"returnNonce":"has.a.dot.in.it.0123456789"}`, `{"extra":1}`} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/session/step-up/identity-provider/start", strings.NewReader(body))
		setOwnerBrowserRequest(request)
		response := httptest.NewRecorder()
		routes.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest || len(response.Result().Cookies()) != 0 {
			t.Fatalf("start with %s = %d", body, response.Code)
		}
	}
}

// A provider that answers an error without the state it was sent still ends
// the step-up of a browser holding exactly one step-up attempt, as cancelled,
// so the waiting tab is not left until its timeout. It never confirms.
func TestHTTPStepUpErrorCallbackWithoutStateEndsTheSoleStepUpAsCancelled(t *testing.T) {
	t.Parallel()
	authentication := &httpAuthenticationFactoryStub{}
	routes := testHTTPRoutes(t, &httpConfigurationStub{}, authentication)
	response := httptest.NewRecorder()
	routes.ServeHTTP(response, stepUpCallbackRequest("error=access_denied"))
	want := StepUpCompletePath + "?" + url.Values{"result": {string(StepUpCancelled)}, "nonce": {"return-nonce-0123456789ab"}}.Encode()
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != want {
		t.Fatalf("stateless error callback = %d location %q body %q", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	stub := authentication.authentication
	if stub.stepUpCompleteCalls != 0 || stub.completeCalls != 0 {
		t.Fatalf("step-up completions=%d sign-in completions=%d", stub.stepUpCompleteCalls, stub.completeCalls)
	}
	cleared := false
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "__Host-brewmdm-session" || cookie.Name == "__Host-brewmdm-csrf" {
			t.Fatalf("stateless error callback set session cookie %s", cookie.Name)
		}
		cleared = cleared || cookie.Name == stepUpCookieName("step-up-state") && cookie.MaxAge < 0
	}
	if !cleared {
		t.Fatal("stateless error callback did not clear the step-up cookie")
	}
}

// Without state the attempt is known only when it is the browser's sole
// attempt: a browser that is signing in, or holds several step-up attempts,
// gets the sign-in refusal and keeps its step-up cookies.
func TestHTTPStepUpErrorCallbackWithoutStateIsASignInWhenTheAttemptIsAmbiguous(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name  string
		extra *http.Cookie
		query string
	}{
		{"a sign-in is in progress", &http.Cookie{Name: "__Host-brewmdm-oidc-correlation", Value: "sign-in-correlation"}, "error=access_denied"},                                               // #nosec G124 -- request Cookie headers contain only name and value.
		{"two step-up attempts", &http.Cookie{Name: stepUpCookieName("other-step-up-state"), Value: stepUpTestSession + ".other-correlation.other-nonce-0123456789ab"}, "error=access_denied"}, // #nosec G124 -- request Cookie headers contain only name and value.
		{"no error", nil, "code=step-up-code"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			authentication := &httpAuthenticationFactoryStub{}
			routes := testHTTPRoutes(t, &httpConfigurationStub{}, authentication)
			request := stepUpCallbackRequest(test.query)
			if test.extra != nil {
				request.AddCookie(test.extra) // #nosec G124 -- request Cookie headers contain only name and value.
			}
			response := httptest.NewRecorder()
			routes.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || strings.HasPrefix(response.Header().Get("Location"), StepUpCompletePath) {
				t.Fatalf("ambiguous stateless callback = %d location %q", response.Code, response.Header().Get("Location"))
			}
			for _, cookie := range response.Result().Cookies() {
				if strings.HasPrefix(cookie.Name, stepUpCookiePrefix) {
					t.Fatalf("ambiguous stateless callback cleared step-up cookie %s", cookie.Name)
				}
			}
			if stub := authentication.authentication; stub.stepUpCompleteCalls != 0 || stub.completeCalls != 0 {
				t.Fatalf("step-up completions=%d sign-in completions=%d", stub.stepUpCompleteCalls, stub.completeCalls)
			}
		})
	}
}

// Abandoned attempts leave their cookies until they expire. A new attempt
// keeps the browser's step-up cookies within maxStepUpAttemptCookies by
// clearing the oldest, so the Cookie header stops growing.
func TestHTTPStepUpStartClearsTheOldestAbandonedAttemptCookies(t *testing.T) {
	t.Parallel()
	authentication := &httpAuthenticationFactoryStub{authentication: httpAuthenticationStub{stepUpBegin: AuthorizationRequest{
		URL: "https://issuer.example.test/authorize?state=start-state", BrowserCorrelation: "step-up-correlation", AttemptRef: uuid.MustParse(stepUpTestAttempt),
	}}}
	routes := testHTTPRoutes(t, &httpConfigurationStub{}, authentication)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/session/step-up/identity-provider/start", strings.NewReader(`{"returnNonce":"return-nonce-0123456789ab"}`))
	setOwnerBrowserRequest(request)
	held := []string{"abandoned-1", "abandoned-2", "abandoned-3", "abandoned-4", "abandoned-5"}
	for _, state := range held {
		request.AddCookie(&http.Cookie{Name: stepUpCookieName(state), Value: stepUpTestSession + ".old-correlation"}) // #nosec G124 -- request Cookie headers contain only name and value.
	}
	response := httptest.NewRecorder()
	routes.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("start = %d %q", response.Code, response.Body.String())
	}
	var cleared []string
	set := ""
	for _, cookie := range response.Result().Cookies() {
		switch {
		case cookie.MaxAge < 0:
			cleared = append(cleared, cookie.Name)
		case cookie.Name == stepUpCookieName("start-state"):
			set = cookie.Value
		default:
			t.Fatalf("unexpected cookie %#v", cookie)
		}
	}
	want := []string{stepUpCookieName("abandoned-1"), stepUpCookieName("abandoned-2")}
	if set == "" || len(cleared) != len(want) || cleared[0] != want[0] || cleared[1] != want[1] {
		t.Fatalf("new attempt set=%q cleared=%v, want the two oldest %v cleared", set, cleared, want)
	}
	if kept := len(held) - len(cleared) + 1; kept != maxStepUpAttemptCookies {
		t.Fatalf("browser keeps %d step-up cookies, want %d", kept, maxStepUpAttemptCookies)
	}

	// Below the bound nothing is cleared.
	few := httptest.NewRequest(http.MethodPost, "/api/v1/session/step-up/identity-provider/start", strings.NewReader("{}"))
	setOwnerBrowserRequest(few)
	for _, state := range held[:maxStepUpAttemptCookies-1] {
		few.AddCookie(&http.Cookie{Name: stepUpCookieName(state), Value: stepUpTestSession + ".old-correlation"}) // #nosec G124 -- request Cookie headers contain only name and value.
	}
	answer := httptest.NewRecorder()
	routes.ServeHTTP(answer, few)
	if cookies := answer.Result().Cookies(); answer.Code != http.StatusOK || len(cookies) != 1 || cookies[0].MaxAge < 0 {
		t.Fatalf("start below the bound = %d cookies %#v", answer.Code, cookies)
	}
}
