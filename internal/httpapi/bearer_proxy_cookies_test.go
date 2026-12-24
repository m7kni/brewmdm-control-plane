package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// proxyCookieReadAuthority admits every bearer with the read scope it is asked
// for, and counts the admissions.
type proxyCookieReadAuthority struct{ admissions *int }

func (authority proxyCookieReadAuthority) AdmitRead(_ context.Context, _ string, scope apitoken.Scope, _ string) (apitoken.Actor, error) {
	*authority.admissions++
	return apitoken.Actor{UseID: uuid.New(), TokenID: uuid.NewString(), Scope: scope, MintedByUserID: uuid.NewString()}, nil
}

// proxyCookieMCPAuthority refuses every bearer, so a request that passes the
// browser-state check answers 401 and one that fails it answers 400.
type proxyCookieMCPAuthority struct{}

func (proxyCookieMCPAuthority) LiveReadScopes(context.Context, string) ([]apitoken.Scope, error) {
	return nil, apitoken.ErrUnauthorized
}

func (proxyCookieMCPAuthority) AdmitExactRead(context.Context, string, apitoken.Scope) (apitoken.Actor, error) {
	return apitoken.Actor{}, apitoken.ErrUnauthorized
}

type proxyCookieCase struct {
	name    string
	source  runtimesettings.Source
	cookies []string
	headers map[string]string
	admit   bool
}

// proxyCookieCases are the same for every bearer route: only a request whose
// cookies are all on the list is admitted, and the browser headers refuse
// whatever the cookies are.
func proxyCookieCases() []proxyCookieCase {
	cases := []proxyCookieCase{
		{name: "no cookie", admit: true},
		{name: "only the shipped proxy cookie", cookies: []string{"CF_Authorization=edge-assertion-fixture"}, admit: true},
		{name: "the proxy cookie twice on two lines", cookies: []string{"CF_Authorization=a", "CF_Authorization=b"}, admit: true},
		{name: "session cookie", cookies: []string{"__Host-brewmdm-session=session-fixture"}},
		{name: "proxy cookie and CSRF cookie", cookies: []string{"CF_Authorization=a; __Host-brewmdm-csrf=csrf-fixture"}},
		{name: "proxy cookie and an unlisted cookie on another line", cookies: []string{"CF_Authorization=a", "unlisted=b"}},
		{name: "unlisted cookie", cookies: []string{"unlisted=b"}},
		{name: "name in another case", cookies: []string{"cf_authorization=a"}},
		{name: "cookie without a value separator", cookies: []string{"CF_Authorization"}},
		{name: "empty cookie header", cookies: []string{""}},
		{name: "trailing separator", cookies: []string{"CF_Authorization=a;"}},
		{name: "saved list replaces the shipped one", source: runtimesettings.Static{"apiTokens.ignoredProxyCookies": []string{"_oauth2_proxy"}}, cookies: []string{"CF_Authorization=a"}},
		{name: "cookie on the saved list", source: runtimesettings.Static{"apiTokens.ignoredProxyCookies": []string{"_oauth2_proxy"}}, cookies: []string{"_oauth2_proxy=a"}, admit: true},
		{name: "empty saved list", source: runtimesettings.Static{"apiTokens.ignoredProxyCookies": []string{}}, cookies: []string{"CF_Authorization=a"}},
		{name: "a saved own cookie is never applied", source: runtimesettings.Static{"apiTokens.ignoredProxyCookies": []string{"__Host-brewmdm-session"}}, cookies: []string{"__Host-brewmdm-session=session-fixture"}},
	}
	// Each header refuses on presence alone, whatever its value.
	for _, name := range []string{"X-CSRF-Token", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode"} {
		cases = append(cases,
			proxyCookieCase{name: name + " alone", headers: map[string]string{name: "present"}},
			proxyCookieCase{name: name + " with the proxy cookie", cookies: []string{"CF_Authorization=a"}, headers: map[string]string{name: "present"}})
	}
	for i := range cases {
		if cases[i].source == nil {
			cases[i].source = runtimesettings.Static(nil) // A working source with no override.
		}
	}
	unavailable := runtimesettings.NewStore(nil, runtimesettings.Shipped)
	return append(cases,
		proxyCookieCase{name: "shipped proxy cookie while settings are unavailable", source: unavailable, cookies: []string{"CF_Authorization=fixture"}},
		proxyCookieCase{name: "no cookie while settings are unavailable", source: unavailable, admit: true},
		proxyCookieCase{name: "shipped proxy cookie with no settings source", cookies: []string{"CF_Authorization=fixture"}},
	)
}

func proxyCookieRequest(method, target string, tc proxyCookieCase) *http.Request {
	request := httptest.NewRequest(method, target, nil)
	request.Header.Set("Authorization", "Bearer token-fixture")
	for _, line := range tc.cookies {
		request.Header.Add("Cookie", line)
	}
	for name, value := range tc.headers {
		request.Header.Set(name, value)
	}
	return request
}

// seen records what a handler behind admission received.
type seen struct {
	calls                 int
	cookie, authorization bool
}

func (s *seen) record(r *http.Request) {
	s.calls++
	s.cookie = headerPresent(r, "Cookie")
	s.authorization = headerPresent(r, "Authorization")
}

func TestAgentCredentialRoutesIgnoreOnlyListedProxyCookies(t *testing.T) {
	t.Parallel()
	for _, tc := range proxyCookieCases() {
		t.Run(tc.name, func(t *testing.T) {
			admissions, handler := new(int), &seen{}
			router := chi.NewRouter()
			if tc.source != nil {
				router.Use(withRuntimeSettingsSource(tc.source))
			}
			router.Use(func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					next.ServeHTTP(w, r.WithContext(contextWithAgentAuthority(r.Context(), proxyCookieTokens{admissions: admissions})))
				})
			})
			router.Method(http.MethodGet, "/api/v1/agent-proxy-cookie", agentOperation{capability: authz.GovernanceRead, handler: func(w http.ResponseWriter, r *http.Request) {
				handler.record(r)
				if _, ok := auth.AdmittedAgent(r.Context()); !ok {
					t.Error("handler ran without an admitted agent")
				}
				w.WriteHeader(http.StatusNoContent)
			}})
			response := httptest.NewRecorder()
			router.ServeHTTP(response, proxyCookieRequest(http.MethodGet, "/api/v1/agent-proxy-cookie", tc))
			assertProxyCookieOutcome(t, tc, response, *admissions, handler)
		})
	}
}

func TestReadScopedTokenRoutesIgnoreOnlyListedProxyCookies(t *testing.T) {
	t.Parallel()
	for _, tc := range proxyCookieCases() {
		t.Run(tc.name, func(t *testing.T) {
			admissions, handler := new(int), &seen{}
			router := chi.NewRouter()
			if tc.source != nil {
				router.Use(withRuntimeSettingsSource(tc.source))
			}
			router.Use(func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), readAuthorityKey{}, readScopeAuthority(proxyCookieReadAuthority{admissions: admissions}))))
				})
			})
			router.Method(http.MethodGet, "/api/v1/read-proxy-cookie", readScoped(apitoken.FleetRead, func(http.ResponseWriter, *http.Request) {
				t.Error("a read-scoped token reached the browser handler")
			}, func(w http.ResponseWriter, r *http.Request, session auth.Session) {
				handler.record(r)
				if session.ReadGrant == nil {
					t.Error("scoped handler ran without a read grant")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			response := httptest.NewRecorder()
			router.ServeHTTP(response, proxyCookieRequest(http.MethodGet, "/api/v1/read-proxy-cookie", tc))
			assertProxyCookieOutcome(t, tc, response, *admissions, handler)
		})
	}
}

// The MCP endpoint refuses Origin as forbidden before anything else and never
// reads Sec-Fetch-Mode, so only its cookie outcomes are compared here.
func TestMCPEndpointIgnoresOnlyListedProxyCookies(t *testing.T) {
	t.Parallel()
	endpoint := mcpEndpoint{authority: proxyCookieMCPAuthority{}, requestBytes: 1 << 16}
	for _, tc := range proxyCookieCases() {
		if len(tc.headers) != 0 {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			request := proxyCookieRequest(http.MethodPost, mcpPath, tc)
			request.Header.Set("Content-Type", "application/json")
			request.Body = http.NoBody
			if tc.source != nil {
				request = request.WithContext(context.WithValue(request.Context(), runtimeSettingsSourceKey{}, tc.source))
			}
			response := httptest.NewRecorder()
			endpoint.serve(response, request)
			want := http.StatusBadRequest
			if tc.admit {
				want = http.StatusUnauthorized // reached bearer admission
			}
			if response.Code != want {
				t.Fatalf("status = %d, want %d: %s", response.Code, want, response.Body)
			}
		})
	}
}

func assertProxyCookieOutcome(t *testing.T, tc proxyCookieCase, response *httptest.ResponseRecorder, admissions int, handler *seen) {
	t.Helper()
	if !tc.admit {
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "invalid-request") || admissions != 0 || handler.calls != 0 {
			t.Fatalf("status %d body %s admissions %d handler calls %d; want invalid-request before admission", response.Code, response.Body, admissions, handler.calls)
		}
		return
	}
	if response.Code != http.StatusNoContent || admissions != 1 || handler.calls != 1 {
		t.Fatalf("status %d body %s admissions %d handler calls %d; want one admission and the handler", response.Code, response.Body, admissions, handler.calls)
	}
	if handler.cookie || handler.authorization {
		t.Fatalf("handler saw Cookie=%t Authorization=%t; want neither", handler.cookie, handler.authorization)
	}
}
