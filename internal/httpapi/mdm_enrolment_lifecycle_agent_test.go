package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
)

// enrolmentAgentAuthority admits one secret, and the enrolment profile grant
// only when it carries it.
type enrolmentAgentAuthority struct {
	actor   apitoken.Actor
	granted bool
	calls   []string
}

func (a *enrolmentAgentAuthority) AdmitAgent(_ context.Context, secret, operation string) (apitoken.Actor, error) {
	a.calls = append(a.calls, "agent "+operation)
	if secret != "fixture-bearer" {
		return apitoken.Actor{}, apitoken.ErrUnauthorized
	}
	return a.actor, nil
}

func (a *enrolmentAgentAuthority) AdmitGrantedAgent(_ context.Context, secret, operation string, grant apitoken.Scope) (apitoken.Actor, error) {
	a.calls = append(a.calls, "granted "+operation+" "+string(grant))
	switch {
	case secret != "fixture-bearer":
		return apitoken.Actor{}, apitoken.ErrUnauthorized
	case !a.granted:
		return apitoken.Actor{}, apitoken.ErrForbidden
	}
	return a.actor, nil
}

// plainAgentAuthority cannot check a grant.
type plainAgentAuthority struct{ authority *enrolmentAgentAuthority }

func (p plainAgentAuthority) AdmitAgent(ctx context.Context, secret, operation string) (apitoken.Actor, error) {
	return p.authority.AdmitAgent(ctx, secret, operation)
}

func TestMDMEnrolmentProfileRouteAdmitsOnlyAGrantedCredential(t *testing.T) {
	t.Parallel()
	profile := []byte("synthetic-cms-payload")
	digest := sha256.Sum256(profile)
	now := time.Now().UTC()
	user := uuid.New()
	authority := &enrolmentAgentAuthority{actor: apitoken.Actor{TokenID: uuid.NewString(), UseID: uuid.New(), Scope: apitoken.AgentOperations, MintedByUserID: user.String()}, granted: true}
	service := &lifecycleRouteService{result: enrolmentlife.IssueResult{SchemaVersion: 1, Delivery: "issued", Profile: profile, Receipt: enrolmentlife.IssueReceipt{IssuanceID: uuid.New(), ProfileUUID: uuid.New(), MDMUUID: uuid.New(), SCEPUUID: uuid.New(), ProfileSHA256: hex.EncodeToString(digest[:]), AccessRights: 8191, IssuedAt: now, ExpiresAt: now.Add(15 * time.Minute)}}}
	browserCalls := 0
	build := func(agents agentAuthority) http.Handler {
		router := chi.NewRouter()
		router.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r.WithContext(contextWithAgentAuthority(r.Context(), agents)))
			})
		})
		if err := MountMDMEnrolmentLifecycleRoutes(router, MDMEnrolmentLifecycleRoutesConfig{ExpectedOrigin: ownerEnrollmentTestOrigin, Service: service, Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			browserCalls++
			return auth.Session{}, auth.ErrSessionUnavailable
		})}); err != nil {
			t.Fatal(err)
		}
		return router
	}
	router := build(authority)
	send := func(handler http.Handler, method, path, body, secret string, edit func(*http.Request)) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Idempotency-Key", "synthetic-key-00000001")
		}
		request.Header.Set("Authorization", "Bearer "+secret)
		if edit != nil {
			edit(request)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	const path, body = "/api/v1/mdm/enrolment-profiles", `{"platform":"macOS"}`

	const tvBody = `{"platform":"tvOS"}`
	for i, tc := range []struct {
		body     string
		platform enrol.Platform
	}{{body, enrol.PlatformMacOS}, {tvBody, enrol.PlatformTVOS}} {
		response := send(router, http.MethodPost, path, tc.body, "fixture-bearer", nil)
		if response.Code != http.StatusCreated || response.Header().Get("Cache-Control") != "no-store" || !strings.Contains(response.Body.String(), `"platform":"`+string(tc.platform)+`"`) {
			t.Fatalf("granted %s issue = %d %s", tc.platform, response.Code, response.Body)
		}
		if len(service.issues) != i+1 || service.issues[i].Platform != tc.platform || service.issues[i].OwnerUserID != user || service.issues[i].SessionID != uuid.Nil || !service.delegated[i] {
			t.Fatalf("service saw %+v delegated=%v", service.issues, service.delegated)
		}
		if want := "granted POST " + path + " agent:enrolment-profiles"; len(authority.calls) != i+1 || authority.calls[i] != want {
			t.Fatalf("admission = %v, want %q", authority.calls, want)
		}
	}

	// Every refusal leaves the service untouched and never falls back to the
	// browser path.
	served := service.calls
	for name, c := range map[string]struct {
		handler http.Handler
		method  string
		path    string
		body    string
		secret  string
		granted bool
		edit    func(*http.Request)
		want    int
	}{
		"credential without the capability": {router, http.MethodPost, path, body, "fixture-bearer", false, nil, http.StatusForbidden},
		"tvOS without the capability":       {router, http.MethodPost, path, tvBody, "fixture-bearer", false, nil, http.StatusForbidden},
		"unknown credential":                {router, http.MethodPost, path, body, "another-bearer", true, nil, http.StatusUnauthorized},
		"authority that cannot check":       {build(plainAgentAuthority{authority}), http.MethodPost, path, body, "fixture-bearer", true, nil, http.StatusUnauthorized},
		"session cookie beside the credential": {router, http.MethodPost, path, body, "fixture-bearer", true, func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: "x", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		}, http.StatusBadRequest},
		"CSRF beside the credential":           {router, http.MethodPost, path, body, "fixture-bearer", true, func(r *http.Request) { r.Header.Set("X-CSRF-Token", "x") }, http.StatusBadRequest},
		"origin beside the credential":         {router, http.MethodPost, path, body, "fixture-bearer", true, func(r *http.Request) { r.Header.Set("Origin", ownerEnrollmentTestOrigin) }, http.StatusBadRequest},
		"fetch metadata beside the credential": {router, http.MethodPost, path, body, "fixture-bearer", true, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin") }, http.StatusBadRequest},
		"two credentials":                      {router, http.MethodPost, path, body, "fixture-bearer", true, func(r *http.Request) { r.Header.Add("Authorization", "Bearer fixture-bearer") }, http.StatusUnauthorized},
		"no idempotency key":                   {router, http.MethodPost, path, body, "fixture-bearer", true, func(r *http.Request) { r.Header.Del("Idempotency-Key") }, http.StatusBadRequest},
		"unknown platform":                     {router, http.MethodPost, path, `{"platform":"audioOS"}`, "fixture-bearer", true, nil, http.StatusBadRequest},
		"watchOS pairing is not served":        {router, http.MethodPost, path, `{"platform":"watchOS"}`, "fixture-bearer", true, nil, http.StatusBadRequest},
		"retirement with browser origin": {router, http.MethodPost, "/api/v1/mdm/enrolment-retirements", `{"enrolmentId":"` + uuid.NewString() + `"}`, "fixture-bearer", false, func(r *http.Request) {
			r.Header.Set("Origin", ownerEnrollmentTestOrigin)
		}, http.StatusBadRequest},
		"channel release with browser origin": {router, http.MethodPost, "/api/v1/mdm/enrolment-channel-releases", `{"enrolmentId":"` + uuid.NewString() + `"}`, "fixture-bearer", false, func(r *http.Request) {
			r.Header.Set("Origin", ownerEnrollmentTestOrigin)
		}, http.StatusBadRequest},
	} {
		authority.granted = c.granted
		response := send(c.handler, c.method, c.path, c.body, c.secret, c.edit)
		if response.Code != c.want || bytes.Contains(response.Body.Bytes(), profile) {
			t.Errorf("%s = %d %s, want %d", name, response.Code, response.Body, c.want)
		}
	}
	if service.calls != served || browserCalls != 0 {
		t.Errorf("refusals reached the service %d times and the browser path %d times", service.calls-served, browserCalls)
	}

	// Retirement and release admit ordinary Owner grants on their own routes.
	// The issuance add-on is neither required nor used for these calls.
	authority.granted = false
	service.err = enrolmentlife.ErrConflict
	for _, route := range []string{"/api/v1/mdm/enrolment-retirements", "/api/v1/mdm/enrolment-channel-releases"} {
		beforeCalls, beforeAdmissions := service.calls, len(authority.calls)
		response := send(router, http.MethodPost, route, `{"enrolmentId":"`+uuid.NewString()+`"}`, "fixture-bearer", nil)
		if response.Code != http.StatusConflict || service.calls != beforeCalls+1 || len(authority.calls) != beforeAdmissions+1 || authority.calls[beforeAdmissions] != "agent POST "+route || browserCalls != 0 {
			t.Errorf("%s: ordinary agent admission did not reach the target-state refusal (status %d)", route, response.Code)
		}
	}

	// The limit answers 429 with how long to wait.
	authority.granted = true
	service.err = &enrolmentlife.RateLimitedError{RetryAfter: 321}
	response := send(router, http.MethodPost, path, body, "fixture-bearer", nil)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") != "321" || response.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("limited issue = %d retry=%q", response.Code, response.Header().Get("Retry-After"))
	}
	service.err = nil

	// The list is an ordinary agent read; it needs no capability of its own.
	authority.granted = false
	credential := uuid.New()
	service.listed = []enrolmentlife.IssuedProfile{{IssuanceID: uuid.New(), IssuedAt: now, ExpiresAt: now, State: "unused", IssuedByOwnerUserID: user, Credential: &enrolmentlife.IssuingCredential{ID: credential, Name: "builder"}}}
	response = send(router, http.MethodGet, path, "", "fixture-bearer", nil)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"credential":{"id":"`+credential.String()+`","name":"builder"}`) || response.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("list = %d %s", response.Code, response.Body)
	}
	if len(service.listers) != 1 || service.listers[0].AgentGrant == nil {
		t.Errorf("the list did not carry the credential: %+v", service.listers)
	}
	service.listed, service.err = nil, enrolmentlife.ErrForbidden
	if response = send(router, http.MethodGet, path, "", "fixture-bearer", nil); response.Code != http.StatusForbidden {
		t.Errorf("refused list = %d", response.Code)
	}
}

// Every operation that needs an explicit capability is listed here: adding one
// is an authority decision, and the OpenAPI document names the capability.
func TestGrantedAgentOperationsAreExplicit(t *testing.T) {
	t.Parallel()
	t.Run("production OIDC", func(t *testing.T) {
		assertExplicitAgentGrants(t, oidcOnlyManifestConfig(t), true)
	})
	t.Run("full legacy inventory", func(t *testing.T) {
		assertExplicitAgentGrants(t, fullManifestRouterConfig(t), false)
	})
}

func manifestExplicitAgentGrants(fileVaultBearer bool) map[string]apitoken.Scope {
	want := map[string]apitoken.Scope{
		"POST /api/v1/device-enrollment/preauthorizations":                                    apitoken.AgentEnrolmentPreauthorizations,
		"POST /api/v1/mdm/enrolment-profiles":                                                 apitoken.AgentEnrolmentProfiles,
		"DELETE /api/v1/endpoint-secrets/{secretId}":                                          apitoken.AgentDeviceSecrets,
		"GET /api/v1/endpoint-secrets":                                                        apitoken.AgentDeviceSecrets,
		"GET /api/v1/endpoint-secrets/{secretId}":                                             apitoken.AgentDeviceSecrets,
		"GET /api/v1/mdm/ade-local-admin-policies":                                            apitoken.AgentDeviceSecrets,
		"GET /api/v1/mdm/enrolments/{enrolmentId}/activation-lock":                            apitoken.AgentDeviceSecrets,
		"GET /api/v1/mdm/enrolments/{enrolmentId}/local-admin":                                apitoken.AgentDeviceSecrets,
		"GET /api/v1/mdm/enrolments/{enrolmentId}/recovery-lock":                              apitoken.AgentDeviceSecrets,
		"POST /api/v1/endpoint-secrets":                                                       apitoken.AgentDeviceSecrets,
		"POST /api/v1/endpoint-secrets/{secretId}/rotate":                                     apitoken.AgentDeviceSecrets,
		"POST /api/v1/mdm/ade-local-admin-policies":                                           apitoken.AgentDeviceSecrets,
		"POST /api/v1/mdm/enrolments/{enrolmentId}/activation-lock/bypass-code/reveal":        apitoken.AgentDeviceSecrets,
		"POST /api/v1/mdm/enrolments/{enrolmentId}/activation-lock/policy":                    apitoken.AgentDeviceSecrets,
		"POST /api/v1/mdm/enrolments/{enrolmentId}/activation-lock/server-bypass-code":        apitoken.AgentDeviceSecrets,
		"POST /api/v1/mdm/enrolments/{enrolmentId}/activation-lock/server-bypass-code/reveal": apitoken.AgentDeviceSecrets,
		"POST /api/v1/mdm/enrolments/{enrolmentId}/local-admin/reveal":                        apitoken.AgentDeviceSecrets,
		"POST /api/v1/mdm/enrolments/{enrolmentId}/local-admin/rotations":                     apitoken.AgentDeviceSecrets,
		"POST /api/v1/mdm/enrolments/{enrolmentId}/recovery-lock/changes":                     apitoken.AgentDeviceSecrets,
		"POST /api/v1/mdm/enrolments/{enrolmentId}/recovery-lock/reveal":                      apitoken.AgentDeviceSecrets,
		"POST /api/v1/mdm/filevault/devices/{deviceChannelId}/recovery-key/rotations":         apitoken.AgentDeviceSecrets,
	}
	if fileVaultBearer {
		want["POST "+mdmFileVaultRevealPath] = apitoken.AgentDeviceSecrets
	}
	return want
}

func assertExplicitAgentGrants(t *testing.T, config RouterConfig, fileVaultBearer bool) {
	t.Helper()
	want := manifestExplicitAgentGrants(fileVaultBearer)
	handler := composeFullManifestRouter(t, config)
	got := map[string]apitoken.Scope{}
	if err := chi.Walk(handler.(chi.Routes), func(method, path string, h http.Handler, _ ...func(http.Handler) http.Handler) error {
		if op, ok := h.(interface{ agentGrant() apitoken.Scope }); ok {
			got[method+" "+path] = op.agentGrant()
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Errorf("granted operations = %v, want %v", got, want)
	}
	for route, grant := range want {
		if got[route] != grant {
			t.Errorf("%s needs %q, want %q", route, got[route], grant)
		}
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	var document struct {
		Paths map[string]map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	post := document.Paths["/api/v1/mdm/enrolment-profiles"]["post"]
	if post["x-agent-credential-grant"] != string(apitoken.AgentEnrolmentProfiles) || post["responses"].(map[string]any)["429"] == nil {
		t.Errorf("OpenAPI does not describe the grant or its limit: %v", post)
	}
	preauthPost := document.Paths["/api/v1/device-enrollment/preauthorizations"]["post"]
	if preauthPost["x-agent-credential-grant"] != string(apitoken.AgentEnrolmentPreauthorizations) || preauthPost["x-agent-credential-capability"] != string(authz.ApproveDeviceEnrollment) {
		t.Errorf("OpenAPI does not describe the preauthorisation grant or capability: %v", preauthPost)
	}
	reveal := document.Paths[mdmFileVaultRevealPath]["post"]
	security, _ := reveal["security"].([]any)
	var browser, bearer int
	for _, choice := range security {
		mode, _ := choice.(map[string]any)
		switch {
		case len(mode) == 2 && mode["BrowserSessionCookie"] != nil && mode["BrowserCSRFCookie"] != nil:
			browser++
		case len(mode) == 1 && mode["APITokenBearer"] != nil:
			bearer++
		default:
			t.Errorf("unexpected FileVault OpenAPI security mode: %v", choice)
		}
	}
	if browser != 1 || fileVaultBearer != (bearer == 1) || bearer > 1 {
		t.Errorf("FileVault OpenAPI security modes: browser=%d, bearer=%d; want one browser mode and bearer=%t", browser, bearer, fileVaultBearer)
	}
	grant, hasGrant := reveal["x-agent-credential-grant"]
	capability, hasCapability := reveal["x-agent-credential-capability"]
	if hasGrant != fileVaultBearer || hasCapability != fileVaultBearer || fileVaultBearer && (grant != string(apitoken.AgentDeviceSecrets) || capability != string(authz.DeviceSecretsReveal)) {
		t.Errorf("FileVault OpenAPI agent grant=%v capability=%v; want explicit Device secrets grant only when bearer=%t", grant, capability, fileVaultBearer)
	}
}
