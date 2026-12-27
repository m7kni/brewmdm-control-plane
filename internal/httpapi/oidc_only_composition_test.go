package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenance"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
)

// retiredByDesign is the deletion inventory of the external identity provider
// design (#1656, "HTTP, CLI and browser deletion inventory"), written here by
// hand so the composition's own list cannot vouch for itself.
var retiredByDesign = []string{
	"POST /api/v1/bootstrap/registration/options",
	"POST /api/v1/bootstrap/registration/verify",
	"POST /api/v1/authentication/options",
	"POST /api/v1/authentication/verify",
	"GET /api/v1/auth/sign-in-options",
	"GET /api/v1/authentication/credentials",
	"POST /api/v1/authentication/credentials/registration/options",
	"POST /api/v1/authentication/credentials/registration/verify",
	"POST /api/v1/authentication/credentials/{credentialId}/revoke",
	"POST /api/v1/authentication/magic-link/request",
	"ANY /email/confirm",
	"POST /api/v1/authentication/recovery/request",
	"POST /api/v1/authentication/recovery/consume",
	"GET /api/v1/authentication/recovery/address",
	"PUT /api/v1/authentication/recovery/address",
	"POST /api/v1/authentication/recovery/registration/options",
	"POST /api/v1/authentication/recovery/registration/verify",
	"GET /api/v1/access/invitations",
	"POST /api/v1/invitations",
	"POST /api/v1/invitations/{invitationId}/resend",
	"POST /api/v1/invitations/acceptance/begin",
	"POST /api/v1/invitations/acceptance/finish",
	"POST /api/v1/development/session",
	"POST /api/v1/oidc/connection",
	"POST /api/v1/oidc/connection/rotate",
	"PUT /api/v1/access/users/{userId}/display-name",
	"POST /api/v1/session/step-up/options",
	"POST /api/v1/session/step-up/verify",
	"POST /api/v1/mdm/filevault/devices/{deviceChannelId}/recovery-key/reveal-challenge",
	"POST /api/v1/mdm/enrolments/{enrolmentId}/activation-lock/bypass-code/reveal-challenge",
}

// stillMountedOutsideOIDC are the retired routes a composition without OIDC
// session authority still mounts. Only tests build one. The code of every other
// retired route is gone (#1670).
var stillMountedOutsideOIDC = map[string]bool{
	"PUT /api/v1/access/users/{userId}/display-name": true,
}

// oidcOnlyManifestConfig is the full manifest composition as the cutover
// composes it: no local minter, and the startup-bound sign-in factory.
func oidcOnlyManifestConfig(t *testing.T) RouterConfig {
	t.Helper()
	config := fullManifestRouterConfig(t)
	config.OIDCSessionAuthority = true
	config.BrowserOrigin = ""
	config.OIDC.Authentication = new(oidc.StartupBoundAuthenticationFactory)
	status, err := quota.NewPostgresAdmissionQuotaStatusReader(new(pgxpool.Pool))
	if err != nil {
		t.Fatal(err)
	}
	if config.Quota, err = quota.NewHTTPHandler(quota.HTTPConfig{
		Sessions: new(auth.Store), OwnerAuthorizer: quota.NewPostgresOwnerAuthorizer(nil), Status: status, ExpectedOrigin: config.OIDC.ExpectedOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	if config.Maintenance, err = maintenance.NewHTTPHandler(maintenance.HTTPConfig{
		Sessions: new(auth.Store), Health: maintenance.NewHealthService(nil), ExpectedOrigin: config.OIDC.ExpectedOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	return config
}

func walkedRoutes(t *testing.T, handler http.Handler) map[string]bool {
	t.Helper()
	methods := map[string]map[string]bool{}
	if err := chi.Walk(handler.(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if methods[route] == nil {
			methods[route] = map[string]bool{}
		}
		methods[route][method] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	walked := map[string]bool{}
	for route, set := range methods {
		for method := range set {
			if set[http.MethodConnect] {
				method = "ANY"
			}
			walked[method+" "+route] = true
		}
	}
	return walked
}

// The OIDC-only composition mounts the production routes less the retired ones:
// device enrolment, MDM bootstrap, API tokens, SCIM and the browser session
// routes all stay.
func TestOIDCOnlyCompositionMountsTheProductionRoutesLessTheRetired(t *testing.T) {
	t.Parallel()
	want := maps.Clone(routeAuthorityManifest)
	for _, route := range retiredByDesign {
		if _, ok := want[route]; ok != stillMountedOutsideOIDC[route] {
			t.Errorf("retired route %s: another composition mounts it = %t, the inventory is stale", route, ok)
		}
		delete(want, route)
	}
	walked := walkedRoutes(t, composeFullManifestRouter(t, oidcOnlyManifestConfig(t)))
	if problems := compareRouteManifest(walked, want); len(problems) > 0 {
		t.Fatalf("OIDC-only composition:\n%s", strings.Join(problems, "\n"))
	}
	for _, route := range []string{
		"GET /api/v1/auth/oidc/start", "GET /api/v1/auth/oidc/callback", "GET /api/v1/oidc/connection", "PUT /api/v1/oidc/admission",
		"GET /api/v1/session", "POST /api/v1/session/refresh", "POST /api/v1/session/logout",
		"GET /api/v1/session/step-up", "POST /api/v1/session/step-up/end", "POST /api/v1/session/step-up/identity-provider/start",
		"POST /api/v1/session/step-up/identity-provider/cancel",
	} {
		if !walked[route] {
			t.Errorf("%s is not mounted", route)
		}
	}
}

// A request for a retired method and path is not routed: 404, or 405 where the
// path keeps another method. With a UI fallback configured the emailed-link
// path is still not found, so an old link never opens the console.
func TestOIDCOnlyCompositionRefusesRetiredRequests(t *testing.T) {
	t.Parallel()
	ui := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusTeapot) })
	config := oidcOnlyManifestConfig(t)
	config.UI = ui
	retired := composeFullManifestRouter(t, config)
	status := func(handler http.Handler, method, path string) int {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(method, path, strings.NewReader("{}")))
		return recorder.Code
	}
	replace := strings.NewReplacer("{credentialId}", "1", "{invitationId}", "1", "{userId}", "1", "{deviceChannelId}", "1", "{enrolmentId}", "1")
	for _, route := range retiredByDesign {
		method, path, _ := strings.Cut(route, " ")
		path = replace.Replace(path)
		methods := []string{method}
		if method == "ANY" {
			methods = []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete}
		}
		for _, method := range methods {
			want := http.StatusNotFound
			if route == "POST /api/v1/oidc/connection" {
				want = http.StatusMethodNotAllowed
			}
			if got := status(retired, method, path); got != want {
				t.Errorf("%s %s = %d, want %d", method, path, got, want)
			}
		}
	}
	for _, path := range []string{"/email/confirm/", "/email/confirm//", "/email//confirm", "//email/confirm", "/email/%63onfirm", "/email/confirm%2F"} {
		if got := status(retired, http.MethodGet, path); got != http.StatusNotFound {
			t.Errorf("emailed link spelt %s = %d, want not found", path, got)
		}
	}
	for _, path := range []string{"/devices", "/devices/", "/email", "/email/confirmation"} {
		if got := status(retired, http.MethodGet, path); got != http.StatusTeapot {
			t.Errorf("console path %s = %d, want the UI", path, got)
		}
	}
}

// No local minter can be composed beside OIDC-only sign-in, and neither can a
// sign-in factory that does not enforce the startup binding: the router refuses
// to build, so the process refuses to start.
func TestOIDCOnlyCompositionRefusesOverlappingTrust(t *testing.T) {
	t.Parallel()
	full := fullManifestRouterConfig(t)
	for name, test := range map[string]struct {
		refusal string
		change  func(*RouterConfig)
	}{
		"local sessions":        {"local browser sessions", func(c *RouterConfig) { c.BrowserOrigin = full.BrowserOrigin }},
		"sessions without OIDC": {"require OIDC sign-in", func(c *RouterConfig) { c.OIDC = nil }},
		"unbound sign-in":       {"startup-bound", func(c *RouterConfig) { c.OIDC.Authentication = new(oidc.ActiveConnectionAuthenticationFactory) }},
		"a nil sign-in factory": {"startup-bound", func(c *RouterConfig) { c.OIDC.Authentication = (*oidc.StartupBoundAuthenticationFactory)(nil) }},
		"unavailable OIDC routes": {"startup-bound", func(c *RouterConfig) {
			c.OIDC = oidc.NewUnavailableHTTPRoutesConfig(c.OIDC.Sessions, c.OIDC.ExpectedOrigin)
		}},
	} {
		config := oidcOnlyManifestConfig(t)
		if _, err := NewRouter(config); err != nil {
			t.Fatalf("%s: control = %v", name, err)
		}
		test.change(&config)
		if _, err := NewRouter(config); err == nil || !strings.Contains(err.Error(), test.refusal) {
			t.Errorf("%s: NewRouter = %v, want %q refused", name, err, test.refusal)
		}
	}
}

// A router with neither OIDC sign-in nor browser sessions is allowed: it mounts no
// way to establish, read or end a session. It still refuses every local minter.
func TestOIDCOnlyCompositionWithoutSignInMountsNoSessionRoute(t *testing.T) {
	t.Parallel()
	full := fullManifestRouterConfig(t)
	bare := RouterConfig{ReleaseVersion: "test", Ready: manifestReady{}, OIDCSessionAuthority: true}
	router, err := NewRouter(bare)
	if err != nil {
		t.Fatal(err)
	}
	for route := range walkedRoutes(t, router) {
		_, path, _ := strings.Cut(route, " ")
		for _, prefix := range []string{"/api/v1/session", "/api/v1/auth", "/api/v1/bootstrap", "/api/v1/development", "/api/v1/invitations", "/api/v1/oidc", "/email"} {
			if strings.HasPrefix(path, prefix) {
				t.Errorf("a router without sign-in mounts %s", route)
			}
		}
	}
	for name, add := range map[string]func(*RouterConfig){
		"local browser sessions": func(c *RouterConfig) { c.BrowserOrigin = full.BrowserOrigin },
		"require OIDC sign-in":   func(c *RouterConfig) { c.BrowserSessions = full.BrowserSessions },
	} {
		config := bare
		add(&config)
		if _, err := NewRouter(config); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: NewRouter = %v, want it refused", name, err)
		}
	}
}

// The final walk refuses a retired route whatever mounted it.
func TestOIDCOnlyCompositionWalksForRetiredRoutes(t *testing.T) {
	t.Parallel()
	handler := func(http.ResponseWriter, *http.Request) {}
	for _, route := range retiredByDesign {
		method, path, _ := strings.Cut(route, " ")
		router := chi.NewRouter()
		if method == "ANY" {
			router.HandleFunc(path, handler)
		} else {
			router.MethodFunc(method, path, handler)
		}
		if err := refuseRetiredHumanRoutes(router); err == nil || !strings.Contains(err.Error(), path) {
			t.Errorf("%s = %v, want it refused by name", route, err)
		}
	}
	router := chi.NewRouter()
	router.Get("/api/v1/oidc/connection", handler)
	router.Get("/api/v1/session/step-up", handler)
	if err := refuseRetiredHumanRoutes(router); err != nil {
		t.Errorf("surviving routes = %v", err)
	}
}

// A complete per-reveal assertion is refused by its shape before it reaches
// admission or the reveal service, whichever composition mounts the route.
// Without a session neither body is read, so both are refused as such.
func TestRevealRoutesRefuseRetiredAssertionPayloads(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startQ1SchemaHarness(t)
	person, _ := seedOwnerEnrollmentSession(ctx, t, h, "owner")
	sessionToken := bytes.Repeat([]byte{0x61}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x62}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	token, csrf := profileRemovalHTTPDigest("brewmdm.session-token/v1", sessionToken), profileRemovalHTTPDigest("brewmdm.session-csrf/v1", csrfToken)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, person.ID, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	const assertion = `{"reasonCode":"device_recovery","challengeId":"11111111-1111-4111-8111-111111111111","response":{"id":"YQ","rawId":"YQ","type":"public-key","response":{"clientDataJSON":"e30","authenticatorData":"YQ","signature":"YQ"}}}`
	const reason = `{"reasonCode":"device_recovery"}`
	const fixtureEnrolmentID = "11111111-1111-4111-8111-111111111111"
	for _, route := range []struct{ name, path string }{
		{"FileVault", "/api/v1/mdm/filevault/devices/channel-1/recovery-key/reveal"},
		{"Activation Lock", "/api/v1/mdm/enrolments/" + fixtureEnrolmentID + "/activation-lock/bypass-code/reveal"},
		{"Server Activation Lock", "/api/v1/mdm/enrolments/" + fixtureEnrolmentID + "/activation-lock/server-bypass-code/reveal"},
	} {
		for composition, config := range map[string]RouterConfig{"production": fullManifestRouterConfig(t), "OIDC-only": oidcOnlyManifestConfig(t)} {
			config.BrowserSessions = auth.NewStore(h.ApplicationPool())
			// A signed-in request reads its lifetimes from Settings and its
			// device group scope, so neither can be a placeholder.
			config.RuntimeSettings, config.DeviceGroupScopes = nil, nil
			// A reveal service without a database answers 400 to everything,
			// which would hide whether the shape or the service refused.
			config.MDMFileVaultReveal.Service = filevault.NewRevealService(h.ApplicationPool(), struct{ filevault.RevealCustody }{})
			config.MDMActivationLock.Service = activationlock.NewService(h.ApplicationPool(), struct{ mdm.EscrowCustody }{}, audit.NewPostgresAppender())
			router := composeFullManifestRouter(t, config)
			// reached is true when the request got as far as a placeholder
			// dependency, which panics.
			post := func(body string, signedIn bool) (status int, reached bool) {
				request := httptest.NewRequest(http.MethodPost, route.path, strings.NewReader(body))
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("Origin", "https://manifest.example.test")
				request.Header.Set("Sec-Fetch-Site", "same-origin")
				request.Header.Set("Sec-Fetch-Mode", "cors")
				if signedIn {
					addBrowserSessionCredentials(request, sessionToken, csrfToken)
				}
				recorder := httptest.NewRecorder()
				defer func() {
					if recover() != nil {
						status, reached = 0, true
					}
				}()
				router.ServeHTTP(recorder, request)
				return recorder.Code, false
			}
			if status, reached := post(assertion, true); status != http.StatusBadRequest || reached {
				t.Errorf("%s %s signed-in assertion = %d (reached a dependency %t), want 400", composition, route.name, status, reached)
			}
			// The control: the same session with the reason alone reaches the
			// service, which has nothing to reveal.
			status, _ := post(reason, true)
			if status == http.StatusBadRequest || status == http.StatusUnauthorized {
				t.Errorf("%s %s signed-in reason = %d, want past the shape and session checks", composition, route.name, status)
			}
			for _, body := range []string{reason, assertion} {
				if status, reached := post(body, false); status != http.StatusUnauthorized || reached {
					t.Errorf("%s %s with no session = %d (reached a dependency %t), want 401", composition, route.name, status, reached)
				}
			}
		}
	}
}

// Both compositions advertise the proof their configuration writes actually
// accept. The historical router is a control, not the serving mode.
func TestServedOpenAPIDescribesTheConfigurationWriteProof(t *testing.T) {
	t.Parallel()
	for name, fixture := range map[string]struct {
		config RouterConfig
		proof  string
		other  string
	}{
		"OIDC-only": {oidcOnlyManifestConfig(t), "identity provider", "passkey"},
		"legacy":    {fullManifestRouterConfig(t), "passkey", "identity provider"},
	} {
		t.Run(name, func(t *testing.T) {
			document := servedOpenAPI(t, composeFullManifestRouter(t, fixture.config))
			paths := document["paths"].(map[string]any)
			audit := paths[auditStreamPath].(map[string]any)["put"].(map[string]any)
			certificate := paths["/api/v1/mdm/service-certificates/{slug}"].(map[string]any)["put"].(map[string]any)
			_, schemas := openAPIComponents(document)
			locator := schemas["MDMFleetEnrolmentDetail"].(map[string]any)["properties"].(map[string]any)["fileVaultReveal"].(map[string]any)
			for surface, description := range map[string]string{
				"audit stream 403":  audit["responses"].(map[string]any)["403"].(map[string]any)["description"].(string),
				"certificate save":  certificate["description"].(string),
				"FileVault locator": locator["description"].(string),
			} {
				if !strings.Contains(description, fixture.proof) || strings.Contains(description, fixture.other) {
					t.Errorf("%s does not describe the right proof: %q", surface, description)
				}
			}
		})
	}
}

func TestServedOpenAPIDescribesOIDCRequestRequirements(t *testing.T) {
	t.Parallel()
	const admissionPath = "/api/v1/oidc/admission"
	const stepUpPath = "/api/v1/session/step-up/identity-provider/start"
	const cancelPath = "/api/v1/session/step-up/identity-provider/cancel"
	for _, composition := range []struct {
		name          string
		withAgentRead bool
	}{
		{"browser and delegated read", true},
		{"browser only", false},
	} {
		t.Run(composition.name, func(t *testing.T) {
			config := oidcOnlyManifestConfig(t)
			if composition.withAgentRead {
				// Expose the real service's admission method set to the router's
				// route walk. Only the OpenAPI endpoint is requested.
				config.APITokens.Service = new(apitoken.Service)
			} else {
				config.APITokens = nil
			}
			paths := servedOpenAPI(t, composeFullManifestRouter(t, config))["paths"].(map[string]any)
			for _, request := range []struct{ method, path string }{
				{"get", admissionPath}, {"put", admissionPath}, {"post", stepUpPath}, {"post", cancelPath},
			} {
				t.Run(request.method+" "+request.path, func(t *testing.T) {
					item, _ := paths[request.path].(map[string]any)
					operation, ok := item[request.method].(map[string]any)
					if !ok {
						t.Fatal("operation not documented")
					}
					read := request.method == "get"
					delegated := read && composition.withAgentRead
					wantSecurity := []any{map[string]any{"BrowserSessionCookie": []any{}, "BrowserCSRFCookie": []any{}}}
					var wantCapability any
					if delegated {
						wantSecurity = append(wantSecurity, map[string]any{"APITokenBearer": []any{}})
						wantCapability = "access.read"
					}
					if got := operation["security"]; !reflect.DeepEqual(got, wantSecurity) {
						t.Errorf("security = %v, want %v", got, wantSecurity)
					}
					if got := operation["x-agent-credential-capability"]; got != wantCapability {
						t.Errorf("delegated capability = %v, want %v", got, wantCapability)
					}
					parameters, _ := operation["parameters"].([]any)
					byName := map[string]map[string]any{}
					for _, raw := range parameters {
						parameter := raw.(map[string]any)
						name := parameter["name"].(string)
						if _, duplicate := byName[name]; duplicate {
							t.Errorf("duplicate parameter %s", name)
						}
						byName[name] = parameter
					}
					for _, header := range []struct {
						name, schemaKey, value string
						requiredInBrowser      bool
					}{
						{"X-CSRF-Token", "type", "string", true},
						{"Origin", "format", "uri", !read},
						{"Sec-Fetch-Site", "const", "same-origin", true},
						{"Sec-Fetch-Mode", "const", "cors", true},
					} {
						parameter := byName[header.name]
						schema, _ := parameter["schema"].(map[string]any)
						browserRequired, _ := parameter["x-required-with-browser-session"].(bool)
						if parameter["in"] != "header" || schema[header.schemaKey] != header.value ||
							parameter["required"] != (header.requiredInBrowser && !delegated) ||
							browserRequired != (header.requiredInBrowser && delegated) {
							t.Errorf("%s header contract = %v", header.name, parameter)
						}
					}
				})
			}
		})
	}
}

func servedOpenAPI(t *testing.T, handler http.Handler) map[string]any {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	response, err := server.Client().Get(server.URL + "/api/v1/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("OpenAPI document = %d, %v", response.StatusCode, err)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	return document
}

// Every path the served document names is mounted, no retired operation or
// contract is discoverable, and the surviving reveals take a reason alone.
func TestOIDCOnlyCompositionOpenAPIDescribesOnlyWhatItServes(t *testing.T) {
	t.Parallel()
	document := servedOpenAPI(t, composeFullManifestRouter(t, oidcOnlyManifestConfig(t)))
	paths := document["paths"].(map[string]any)
	for _, route := range retiredByDesign {
		method, path, _ := strings.Cut(route, " ")
		item, ok := paths[path].(map[string]any)
		if !ok {
			continue
		}
		if path != "/api/v1/oidc/connection" || method != "POST" {
			t.Errorf("OpenAPI still names %s", path)
		}
		if _, ok := item[strings.ToLower(method)]; ok {
			t.Errorf("OpenAPI still describes %s", route)
		}
	}
	if item, ok := paths["/api/v1/oidc/connection"].(map[string]any); !ok || item["get"] == nil {
		t.Error("OpenAPI lost the connection read")
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	for _, name := range []string{
		"SignInOptions", "BrowserCredential", "BrowserCredentialList", "BrowserCredentialEnvelope", "BrowserCredentialRegistrationRequest",
		"BrowserCredentialOptions", "BrowserCredentialRevokeResponse", "BrowserStepUpRequest", "BrowserStepUpResponse",
		"MagicLinkRequestV1", "MagicLinkConfirmationV2", "MagicLinkStatusV1", "RecoveryAddressV1", "RecoveryRequestV1", "RecoveryConsumeV1",
		"RecoveryCredentialVerifyV1", "RecoveryAddressStatusV1", "AccessInvitationV1", "AccessInvitationPageV1", "OIDCConnectionMutationV1",
	} {
		if _, ok := schemas[name]; ok {
			t.Errorf("OpenAPI keeps the retired schema %s", name)
		}
	}
	session := schemas["BrowserSessionView"].(map[string]any)
	properties := session["properties"].(map[string]any)
	required := session["required"].([]any)
	for _, name := range []string{"recoveryAddress", "freshNative"} {
		if _, ok := properties[name]; ok || slices.Contains(required, any(name)) {
			t.Errorf("the session view still carries %s", name)
		}
	}
	if len(required) != 9 || len(properties) != 16 {
		t.Errorf("session view = %d required of %d properties, want 9 of 16", len(required), len(properties))
	}
	assignments := properties["assignments"].(map[string]any)
	item := assignments["items"].(map[string]any)
	if slices.Contains(required, any("assignments")) || !reflect.DeepEqual(assignments["type"], []any{"array", "null"}) ||
		!reflect.DeepEqual(manifestSortedKeys(item["properties"].(map[string]any)), []string{"capabilities", "customRoleId", "id", "limited", "role"}) ||
		!reflect.DeepEqual(item["required"], []any{"id", "limited", "capabilities"}) {
		t.Error("unexpected session assignments schema")
	}
	for _, hint := range []string{"appleMDMDisabled", "linuxEnrolmentDisabled"} {
		field, ok := properties[hint].(map[string]any)
		if !ok || field["type"] != "boolean" || field["const"] != true || slices.Contains(required, any(hint)) {
			t.Errorf("OIDC session schema lost its optional positive-only %s member", hint)
		}
	}
	if eligible, ok := properties["deviceDataErasureAuthority"].(map[string]any); !ok || eligible["const"] != true || slices.Contains(required, any("deviceDataErasureAuthority")) {
		t.Error("OIDC session schema lost its optional positive-only device data erasure authority")
	}
	if eligible, ok := properties["protectedRelayWriteEligible"].(map[string]any); !ok || eligible["const"] != true || slices.Contains(required, any("protectedRelayWriteEligible")) {
		t.Error("OIDC session schema lost its optional positive-only protected relay writer eligibility")
	}
	if scoped, ok := properties["deviceGroupScoped"].(map[string]any); !ok || scoped["const"] != true || slices.Contains(required, any("deviceGroupScoped")) {
		t.Error("OIDC session schema lost its optional positive-only deviceGroupScoped member")
	}
	method := schemas["BrowserSessionElevation"].(map[string]any)["properties"].(map[string]any)["method"].(map[string]any)["enum"]
	if !reflect.DeepEqual(method, []any{"identity-provider", "none"}) {
		t.Errorf("step-up methods = %v", method)
	}
	for _, path := range []string{mdmFileVaultRevealPath, mdmActivationLockRevealPath, mdmActivationLockServerRevealPath} {
		operation := paths[path].(map[string]any)["post"].(map[string]any)
		body := operation["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		if path == mdmFileVaultRevealPath {
			alternatives := body["oneOf"].([]any)
			if len(alternatives) != 2 || !reflect.DeepEqual(manifestSortedKeys(alternatives[1].(map[string]any)["properties"].(map[string]any)), []string{"approvalId"}) {
				t.Fatalf("%s does not require an approval id as the separate bearer alternative", path)
			}
			body = alternatives[0].(map[string]any)
		}
		if got := manifestSortedKeys(body["properties"].(map[string]any)); !reflect.DeepEqual(got, []string{"reasonCode"}) {
			t.Errorf("%s browser takes %v, want reasonCode alone", path, got)
		}
		if description := operation["description"].(string); strings.Contains(description, "challengeId") || strings.Contains(description, "assertion") {
			t.Errorf("%s still describes the per-reveal ceremony: %s", path, description)
		}
	}
	if broken := unresolvedOpenAPIReferences(document); len(broken) > 0 {
		t.Errorf("OpenAPI references a removed schema: %v", broken)
	}
	// The two shared reads describe no retired surface or job.
	member := func(schema, name string) map[string]any {
		return schemas[schema].(map[string]any)["properties"].(map[string]any)[name].(map[string]any)
	}
	if surfaces := member("AdmissionQuotaStatusV1", "surface")["enum"]; !reflect.DeepEqual(surfaces, []any{"oidc-authorization"}) {
		t.Errorf("admission quota surfaces = %v", surfaces)
	}
	if domains := member("MaintenanceHealthDomainV1", "domain")["enum"]; !reflect.DeepEqual(domains, []any{"external_device_metadata", "quota", "retention", "transient", "ade_device_sync"}) {
		t.Errorf("maintenance domains = %v", domains)
	}
	view := member("MaintenanceHealthViewV1", "domains")
	rows, err := json.Marshal(view["prefixItems"])
	if err != nil || strings.Contains(string(rows), "invitation") || len(view["prefixItems"].([]any)) != 5 || view["minItems"] != 4.0 || view["maxItems"] != 5.0 {
		t.Errorf("maintenance health rows = %v (%v)", view, err)
	}
	// Retiring an operation leaves no contract behind that nothing uses.
	before := unusedOpenAPISchemas(servedOpenAPI(t, composeFullManifestRouter(t, fullManifestRouterConfig(t))))
	for name := range unusedOpenAPISchemas(document) {
		if !before[name] {
			t.Errorf("OpenAPI keeps %s, which nothing references now", name)
		}
	}
}

// Neither composition's document names a route whose code is gone, and both keep
// the routes people sign in, step up and reveal keys with. The routes only the
// composition without OIDC session authority still mounts are the control: its
// document describes them and the served one does not.
func TestOpenAPIOmitsRetiredRoutesAndKeepsLiveOnes(t *testing.T) {
	t.Parallel()
	for name, fixture := range map[string]struct {
		config RouterConfig
		legacy bool
	}{
		"OIDC-only":    {oidcOnlyManifestConfig(t), false},
		"without OIDC": {fullManifestRouterConfig(t), true},
	} {
		t.Run(name, func(t *testing.T) {
			paths := servedOpenAPI(t, composeFullManifestRouter(t, fixture.config))["paths"].(map[string]any)
			described := func(route string) bool {
				method, path, _ := strings.Cut(route, " ")
				if method == "ANY" {
					method = http.MethodPost
				}
				item, _ := paths[path].(map[string]any)
				return item[strings.ToLower(method)] != nil
			}
			for _, route := range retiredByDesign {
				if want := fixture.legacy && stillMountedOutsideOIDC[route]; described(route) != want {
					t.Errorf("retired route %s described = %t, want %t", route, !want, want)
				}
			}
			for _, route := range []string{
				"GET /api/v1/auth/oidc/start", "GET /api/v1/oidc/connection", "GET /api/v1/access/users",
				"GET /api/v1/session", "GET /api/v1/session/step-up", "POST /api/v1/session/step-up/end",
				"POST /api/v1/session/step-up/identity-provider/start",
				"POST " + mdmFileVaultRevealPath, "POST " + mdmActivationLockRevealPath, "POST " + mdmActivationLockServerRevealPath,
			} {
				if !described(route) {
					t.Errorf("OpenAPI lost the live route %s", route)
				}
			}
		})
	}
}

func unusedOpenAPISchemas(document map[string]any) map[string]bool {
	raw, err := json.Marshal(document)
	if err != nil {
		panic(err)
	}
	unused := map[string]bool{}
	for name := range document["components"].(map[string]any)["schemas"].(map[string]any) {
		if !strings.Contains(string(raw), `"#/components/schemas/`+name+`"`) {
			unused[name] = true
		}
	}
	return unused
}

func unresolvedOpenAPIReferences(document map[string]any) []string {
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	broken := map[string]bool{}
	var visit func(any)
	visit = func(value any) {
		switch value := value.(type) {
		case map[string]any:
			for key, child := range value {
				if reference, ok := child.(string); ok && key == "$ref" {
					name, local := strings.CutPrefix(reference, "#/components/schemas/")
					if _, ok := schemas[name]; local && !ok {
						broken[name] = true
					}
				}
				visit(child)
			}
		case []any:
			for _, child := range value {
				visit(child)
			}
		}
	}
	visit(document)
	names := manifestSortedKeys(broken)
	sort.Strings(names)
	return names
}

// The session projection of the OIDC-only composition carries neither the
// passkey proof nor the recovery address, in either state, and the per-session
// routes need no passkey service.
func TestOIDCOnlyBrowserSessionReturnsTheExactProjection(t *testing.T) {
	t.Parallel()
	idle := time.Date(2026, 8, 5, 20, 0, 0, 0, time.UTC)
	signedIn := auth.BrowserSessionView{
		Authenticated: true, UserID: "22222222-2222-4222-8222-222222222222", Role: authz.Auditor, Assignments: fixtureSessionAssignments(authz.Auditor), Scope: authz.GeneralSession,
		IdleExpiresAt: idle, AbsoluteExpiresAt: idle.Add(time.Hour),
	}
	capabilities, err := json.Marshal(authz.Capabilities(authz.Auditor))
	if err != nil {
		t.Fatal(err)
	}
	for want, view := range map[string]auth.BrowserSessionView{
		`{"authenticated":false,"userId":null,"displayName":null,"role":null,"capabilities":[],"scope":null,"ownerAuthority":false,"idleExpiresAt":null,"absoluteExpiresAt":null}`:                                                                                                                                                                                                                                                     {},
		`{"authenticated":false,"userId":null,"displayName":null,"role":null,"capabilities":[],"scope":null,"ownerAuthority":false,"idleExpiresAt":null,"absoluteExpiresAt":null,"endReason":"idle-timeout"}`:                                                                                                                                                                                                                          {EndReason: auth.SessionEndedIdleTimeout},
		`{"assignments":[{"id":"33333333-3333-4333-8333-333333333333","role":"auditor","limited":false,"capabilities":` + string(capabilities) + `}],"authenticated":true,"userId":"22222222-2222-4222-8222-222222222222","displayName":null,"role":"auditor","capabilities":` + string(capabilities) + `,"scope":"general","ownerAuthority":false,"idleExpiresAt":"2026-08-05T20:00:00Z","absoluteExpiresAt":"2026-08-05T21:00:00Z"}`: signedIn,
	} {
		router := chi.NewRouter()
		store := browserSessionStoreStub{get: func(context.Context, []byte, []byte) (auth.BrowserSessionView, error) { return view, nil }}
		if err := mountBrowserSessionRoutesForTest(router, browserSessionRoutesTestConfig{Store: store, ExpectedOrigin: browserSessionTestOrigin, OIDCOnly: true}); err != nil {
			t.Fatal(err)
		}
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, browserSessionGET("/api/v1/session", nil, nil))
		if recorder.Code != http.StatusOK || strings.TrimSpace(recorder.Body.String()) != want {
			t.Errorf("session = %d %s\nwant %s", recorder.Code, recorder.Body, want)
		}
	}
}

func TestMountOIDCBrowserSessionRoutesRejectsIncompleteDependencies(t *testing.T) {
	t.Parallel()
	store := new(auth.Store)
	for name, mount := range map[string]func() error{
		"nil store":  func() error { return MountOIDCBrowserSessionRoutes(chi.NewRouter(), nil, browserSessionTestOrigin) },
		"nil router": func() error { return MountOIDCBrowserSessionRoutes(nil, store, browserSessionTestOrigin) },
		"insecure origin": func() error {
			return MountOIDCBrowserSessionRoutes(chi.NewRouter(), store, "http://console.example.test")
		},
		"origin with a path": func() error {
			return MountOIDCBrowserSessionRoutes(chi.NewRouter(), store, browserSessionTestOrigin+"/")
		},
	} {
		if mount() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if err := MountOIDCBrowserSessionRoutes(chi.NewRouter(), store, browserSessionTestOrigin); err != nil {
		t.Errorf("complete dependencies = %v", err)
	}
}
