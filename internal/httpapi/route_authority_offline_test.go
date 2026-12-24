package httpapi

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// A zero binding means no observable wrapper, not a public route. Browser,
// device and service checks inside opaque handlers are not discoverable here.
type offlineRouteBinding struct {
	agent      bool
	capability authz.Capability // Empty with agent set means structural Owner.
	grant      apitoken.Scope
	readScope  apitoken.Scope
	hasGrant   bool
	hasRead    bool
}

type offlineRegistration struct {
	key     string
	binding offlineRouteBinding
}

// inspectOfflineRegistrations reads the final chi tree without invoking the
// handlers. Keep the wildcard marker and concrete methods: chi.Walk drops the
// marker, and an explicit CONNECT does not imply an all-method registration.
// A final tree cannot show registrations that chi already overwrote.
func inspectOfflineRegistrations(t *testing.T, handler http.Handler) []offlineRegistration {
	t.Helper()
	routes, ok := handler.(chi.Routes)
	if !ok {
		t.Fatalf("composed router is %T, not chi.Routes", handler)
	}
	var registered []offlineRegistration
	var walk func(chi.Routes, string)
	walk = func(routes chi.Routes, prefix string) {
		for _, route := range routes.Routes() {
			pattern := prefix + route.Pattern
			for method, leaf := range route.Handlers {
				if method == "*" {
					if route.SubRoutes != nil {
						continue // chi's subrouter mount marker is not an operation.
					}
					method = "ANY"
				}
				if chain, ok := leaf.(*chi.ChainHandler); ok {
					leaf = chain.Endpoint
				}
				var binding offlineRouteBinding
				key := method + " " + strings.ReplaceAll(pattern, "/*/", "/")
				capability, _, admitted, err := agentAdmission(routeAuthorityManifest[key], leaf)
				if err != nil {
					t.Fatalf("%s: %v", key, err)
				}
				binding.agent, binding.capability = admitted, capability
				if operation, ok := leaf.(interface{ agentGrant() apitoken.Scope }); ok {
					binding.hasGrant, binding.grant = true, operation.agentGrant()
				}
				if operation, ok := leaf.(registeredReadScopeOperation); ok {
					binding.hasRead, binding.readScope = true, operation.readScope()
				}
				registered = append(registered, offlineRegistration{key, binding})
			}
			if route.SubRoutes != nil {
				walk(route.SubRoutes, pattern)
			}
		}
	}
	walk(routes, "")
	return registered
}

// Compare one surface at a time. Repeated observations are refused rather than
// silently overwritten. This is an offline assertion, not a startup decision.
func compareOfflineRegistrations(want map[string]offlineRouteBinding, observed []offlineRegistration) []string {
	grouped := map[string][]offlineRouteBinding{}
	for _, route := range observed {
		grouped[route.key] = append(grouped[route.key], route.binding)
	}
	var problems []string
	for key, bindings := range grouped {
		if len(bindings) > 1 {
			problems = append(problems, "duplicate: "+key)
		}
		declared, ok := want[key]
		if !ok {
			problems = append(problems, "unexpected: "+key)
		} else if len(bindings) == 1 && bindings[0] != declared {
			problems = append(problems, "binding mismatch: "+key)
		}
	}
	for key := range want {
		if _, ok := grouped[key]; !ok {
			problems = append(problems, "missing: "+key)
		}
	}
	slices.Sort(problems)
	return problems
}

func assertOfflineRegistrations(t *testing.T, handler http.Handler, want map[string]offlineRouteBinding) {
	t.Helper()
	if problems := compareOfflineRegistrations(want, inspectOfflineRegistrations(t, handler)); len(problems) != 0 {
		t.Fatalf("offline route registration drift:\n%s", strings.Join(problems, "\n"))
	}
}

func TestRouteAuthorityOfflineServingCompositions(t *testing.T) {
	t.Parallel()
	const fileVault = "POST /api/v1/mdm/filevault/devices/{deviceChannelId}/recovery-key/reveal"
	const mcp = "POST /api/v1/mcp"
	for _, tc := range []struct {
		name      string
		unmounted []string
		adjust    func(*RouterConfig)
	}{
		{name: "full production"},
		{name: "without FileVault reveal", unmounted: []string{fileVault, "POST " + mdmFileVaultRevealApprovalPath}, adjust: func(c *RouterConfig) { c.MDMFileVaultReveal = nil }},
		{name: "without read-scope admission", unmounted: []string{mcp}, adjust: func(c *RouterConfig) {
			// Leave the agent authority and the masked wrappers mounted.
			// Only the service's read-scope admission interface is absent.
			tokens := c.APITokens.Service
			c.APITokens.Service = struct {
				APITokenBrowserService
				agentAuthority
				grantedAgentAuthority
			}{tokens, tokens.(agentAuthority), tokens.(grantedAgentAuthority)}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := oidcOnlyManifestConfig(t)
			if tc.adjust != nil {
				tc.adjust(&config)
			}
			want := expectedOfflineOIDCRegistrations(t)
			for _, unmounted := range tc.unmounted {
				delete(want, unmounted)
			}
			assertOfflineRegistrations(t, composeFullManifestRouter(t, config), want)
		})
	}
}

func expectedOfflineOIDCRegistrations(t *testing.T) map[string]offlineRouteBinding {
	t.Helper()
	delegation := readPublishedAgentCredentialInventory(t)
	grants := manifestExplicitAgentGrants(true)
	want := make(map[string]offlineRouteBinding, len(routeAuthorityManifest))
	for key := range routeAuthorityManifest {
		var binding offlineRouteBinding
		if entry, ok := delegation[key]; ok && entry.availability != "unavailable" {
			name, _, _ := strings.Cut(entry.availability, "+")
			binding.agent = true
			if name != "owner" {
				binding.capability = authz.Capability(name)
			}
		}
		binding.grant, binding.hasGrant = grants[key]
		binding.readScope, binding.hasRead = readScopeTable[key]
		want[key] = binding
	}
	for _, retired := range retiredByDesign {
		delete(want, retired)
	}
	return want
}

func TestRouteAuthorityOfflineOptionalMDMIngress(t *testing.T) {
	t.Parallel()
	inert := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("route inspection served a request") })
	core := MDMRoutesConfig{CheckIn: inert, Connect: inert, SCEP: inert}
	watch := core
	watch.Watch = inert
	ade := core
	ade.ADE = inert
	web := ade
	web.ADEWeb = inert
	platform := ade
	platform.ADEPlatformSSOStart, platform.ADEPlatformSSOCallback = inert, inert
	account := core
	account.AccountDriven = inert
	discovery := core
	discovery.Discovery = inert
	for _, tc := range []struct {
		name   string
		config *MDMRoutesConfig
		extra  []string
	}{
		{name: "absent"},
		{name: "core", config: &core},
		{name: "with paired Watch", config: &watch, extra: []string{"POST /mdm/v1/watch/enrol"}},
		{name: "with ADE", config: &ade, extra: []string{"POST /mdm/v1/ade/enroll"}},
		{name: "with ADE web sign-in", config: &web, extra: []string{"POST /mdm/v1/ade/enroll", "GET /mdm/v1/ade/auth", "GET /mdm/v1/ade/auth/callback"}},
		{name: "with Platform SSO", config: &platform, extra: []string{"POST /mdm/v1/ade/enroll", "GET /mdm/v1/ade/psso/authenticate/{reference}", "GET /mdm/v1/ade/psso/callback"}},
		{name: "with account-driven enrolment", config: &account, extra: []string{"GET /.well-known/com.apple.remotemanagement", "GET /mdm/v1/account-driven/authenticate/{reference}", "GET /mdm/v1/account-driven/employee/callback", "POST /mdm/v1/account-driven/enrol"}},
		{name: "with discovery", config: &discovery, extra: []string{"GET /MDMServiceConfig"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := map[string]offlineRouteBinding{
				"GET /healthz": {}, "GET /readyz": {}, "GET /readyz/database": {},
				"GET /api/v1/system/info": {}, "GET /api/v1/openapi.json": {},
			}
			if tc.config != nil {
				for _, key := range []string{"PUT /mdm/v1/checkin", "PUT /mdm/v1/connect", "GET /mdm/v1/scep", "POST /mdm/v1/scep"} {
					want[key] = offlineRouteBinding{}
				}
			}
			for _, key := range tc.extra {
				want[key] = offlineRouteBinding{}
			}
			config := RouterConfig{ReleaseVersion: "manifest", Ready: manifestReady{}, OIDCSessionAuthority: true, MDM: tc.config}
			assertOfflineRegistrations(t, composeFullManifestRouter(t, config), want)
		})
	}
}

func TestRouteAuthorityOfflineSeparateSurfaces(t *testing.T) {
	t.Parallel()
	t.Run("private hosted catalogue", func(t *testing.T) {
		want := make(map[string]offlineRouteBinding, len(hostedPackageRouteAuthorityManifest))
		for key := range hostedPackageRouteAuthorityManifest {
			want[key] = offlineRouteBinding{}
		}
		assertOfflineRegistrations(t, hostedRouter(t, &hostedRouteService{}), want)
	})
	t.Run("isolated agent notices", func(t *testing.T) {
		want := make(map[string]offlineRouteBinding, len(agentNoticeRouteAuthorityManifest))
		for key := range agentNoticeRouteAuthorityManifest {
			want[key] = offlineRouteBinding{}
		}
		assertOfflineRegistrations(t, privateAgentNoticeRouter(t, &agentNoticeFake{}), want)
	})
}

func TestRouteAuthorityOfflineRejectsSyntheticDrift(t *testing.T) {
	t.Parallel()
	const key = "GET /fixture/first"
	inert := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("route inspection served a request") })
	observe := func(t *testing.T, path string, handler http.Handler) []offlineRegistration {
		t.Helper()
		router := chi.NewRouter()
		router.Method(http.MethodGet, path, handler)
		return inspectOfflineRegistrations(t, router)
	}
	agent := agentOperation{authz.FleetRead, inert}
	wrongScope := readScopedOperation{agentOperation: agent, scope: apitoken.PolicyRead}
	for _, tc := range []struct {
		name     string
		expected offlineRouteBinding
		handler  http.Handler
		path     string
		copies   int
		problems []string
	}{
		{name: "matching registration", handler: agent, copies: 1, expected: offlineRouteBinding{agent: true, capability: authz.FleetRead}},
		{name: "omitted registration", problems: []string{"missing: " + key}},
		{name: "different template", handler: inert, path: "/fixture/other", copies: 1, problems: []string{"missing: " + key, "unexpected: GET /fixture/other"}},
		{name: "omitted binding", handler: inert, copies: 1, expected: offlineRouteBinding{agent: true, capability: authz.FleetRead}, problems: []string{"binding mismatch: " + key}},
		{name: "wrong capability", handler: agent, copies: 1, expected: offlineRouteBinding{agent: true, capability: authz.PolicyRead}, problems: []string{"binding mismatch: " + key}},
		{name: "wrong explicit grant", handler: deviceSecretsOperation(authz.FleetRead, inert), copies: 1, expected: offlineRouteBinding{agent: true, capability: authz.FleetRead, hasGrant: true, grant: apitoken.AgentEnrolmentProfiles}, problems: []string{"binding mismatch: " + key}},
		{name: "wrong masked scope", handler: wrongScope, copies: 1, expected: offlineRouteBinding{agent: true, capability: authz.FleetRead, hasRead: true, readScope: apitoken.FleetRead}, problems: []string{"binding mismatch: " + key}},
		{name: "duplicate observations", handler: inert, copies: 2, problems: []string{"duplicate: " + key}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := tc.path
			if path == "" {
				path = "/fixture/first"
			}
			var observed []offlineRegistration
			for range tc.copies {
				// Observe each copy before any tree could overwrite one.
				observed = append(observed, observe(t, path, tc.handler)...)
			}
			if got := compareOfflineRegistrations(map[string]offlineRouteBinding{key: tc.expected}, observed); !slices.Equal(got, tc.problems) {
				t.Fatalf("registration comparison = %q, want %q", got, tc.problems)
			}
		})
	}
}
