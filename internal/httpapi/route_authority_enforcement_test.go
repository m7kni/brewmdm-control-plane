package httpapi

import (
	"context"
	"encoding/csv"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestRouteAuthorityLiveMiddlewareRefusesUnmanifestedRoute(t *testing.T) {
	t.Parallel()
	t.Run("post-init rogue route on NewRouter fails closed 403", func(t *testing.T) {
		router, err := NewRouter(RouterConfig{ReleaseVersion: "manifest", Ready: manifestReady{}})
		if err != nil {
			t.Fatalf("NewRouter: %v", err)
		}
		mux, ok := router.(chi.Router)
		if !ok {
			t.Fatalf("NewRouter returned %T, want chi.Router", router)
		}
		called := false
		mux.Get("/api/v1/unmanifested-probe", func(w http.ResponseWriter, _ *http.Request) {
			called = true
			w.WriteHeader(http.StatusOK)
		})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://manifest.example.test/api/v1/unmanifested-probe", nil))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("unmanifested route status = %d, want %d (called=%v)", rec.Code, http.StatusForbidden, called)
		}
		if called {
			t.Fatal("unmanifested handler executed despite live route authority middleware")
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", got)
		}
	})

	t.Run("uninitialized registry fails closed 403", func(t *testing.T) {
		router := chi.NewRouter()
		var uninitialized routeAuthorityRegistry
		router.Use(routeAuthorityBoundary(router, &uninitialized))
		called := false
		router.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
			called = true
			w.WriteHeader(http.StatusOK)
		})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://manifest.example.test/healthz", nil))
		if rec.Code != http.StatusForbidden || called {
			t.Fatalf("uninitialized registry: status=%d called=%v, want 403 and handler not called", rec.Code, called)
		}
	})
}

// TestRouteAuthorityReflectionCompleteness proves 100% of active registered
// HTTP routes across every live router composition match an explicit entry in
// routeAuthorityManifest (or hostedPackageRouteAuthorityManifest), and that
// registering any unmanifested route deterministically fails router init.
func TestRouteAuthorityReflectionCompleteness(t *testing.T) {
	t.Parallel()

	t.Run("every active route across compositions matches compiled manifest", func(t *testing.T) {
		compositions := []struct {
			name        string
			handler     http.Handler
			manifest    map[string]routeAuthority
			allowPublic bool
			exact       bool
		}{
			{
				name:        "full NewRouter",
				handler:     composeFullManifestRouter(t, fullManifestRouterConfig(t)),
				manifest:    legacyRouteAuthorityManifest(),
				allowPublic: true,
				exact:       true,
			},
			{
				name:        "OIDC-only production NewRouter",
				handler:     composeFullManifestRouter(t, oidcOnlyManifestConfig(t)),
				manifest:    routeAuthorityManifest,
				allowPublic: true,
			},
			{
				name: "OIDC-only without scoped bearer admission",
				handler: func() http.Handler {
					cfg := oidcOnlyManifestConfig(t)
					cfg.APITokens = nil
					return composeFullManifestRouter(t, cfg)
				}(),
				manifest:    routeAuthorityManifest,
				allowPublic: true,
			},
			{
				name:        "private hosted package router",
				handler:     hostedRouter(t, &hostedRouteService{}),
				manifest:    hostedPackageRouteAuthorityManifest,
				allowPublic: false,
				exact:       true,
			},
		}

		for _, tc := range compositions {
			t.Run(tc.name, func(t *testing.T) {
				routes, ok := tc.handler.(chi.Routes)
				if !ok {
					t.Fatalf("composition %s returned %T, want chi.Routes", tc.name, tc.handler)
				}
				registry, err := compileRouteAuthorityWithOptions(routes, tc.manifest, tc.allowPublic)
				if err != nil {
					t.Fatalf("compileRouteAuthority(%s): %v", tc.name, err)
				}
				registered, err := inspectMountedRoutes(routes)
				if err != nil {
					t.Fatalf("inspectMountedRoutes(%s): %v", tc.name, err)
				}
				if len(registered) == 0 {
					t.Fatalf("%s mounted zero routes", tc.name)
				}
				seen := make(map[string]bool, len(registered))
				for _, route := range registered {
					if route.method == "ANY" {
						entry, ok := registry.lookup(http.MethodGet, route.pattern)
						if !ok || entry.key != route.key {
							t.Fatalf("%s: compiled registry missing wildcard route %s", tc.name, route.key)
						}
						seen[route.key] = true
						continue
					}
					entry, ok := registry.lookup(route.method, route.pattern)
					if !ok {
						t.Fatalf("%s: compiled registry missing concrete route %s", tc.name, route.key)
					}
					seen[entry.key] = true
				}
				if tc.exact {
					for key := range tc.manifest {
						if !seen[key] {
							t.Errorf("%s: manifest entry %s is not mounted", tc.name, key)
						}
					}
				}
			})
		}
	})

	t.Run("adding an unmanifested route deterministically fails router init", func(t *testing.T) {
		inert := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("init check invoked handler") })
		for _, tc := range []struct {
			name     string
			register func(chi.Router)
			wantKey  string
		}{
			{
				name:     "unmanifested GET API route",
				register: func(r chi.Router) { r.Get("/api/v1/unmanifested-probe", inert) },
				wantKey:  "GET /api/v1/unmanifested-probe",
			},
			{
				name:     "unmanifested POST agent route",
				register: func(r chi.Router) { r.Post("/agent/v1/unmanifested-probe", inert) },
				wantKey:  "POST /agent/v1/unmanifested-probe",
			},
			{
				name:     "unmanifested wildcard HandleFunc route",
				register: func(r chi.Router) { r.HandleFunc("/unmanifested-any", inert) },
				wantKey:  "ANY /unmanifested-any",
			},
			{
				name: "unmanifested nested chi.Route subrouter",
				register: func(r chi.Router) {
					r.Route("/api/v1/shadow", func(sub chi.Router) {
						sub.Delete("/secret/{id}", inert)
					})
				},
				wantKey: "DELETE /api/v1/shadow/secret/{id}",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				router := chi.NewRouter()
				router.Get("/healthz", inert)
				tc.register(router)
				_, err := compileRouteAuthority(router, routeAuthorityManifest)
				if err == nil {
					t.Fatalf("compileRouteAuthority succeeded despite unmanifested route %s", tc.wantKey)
				}
				if !strings.Contains(err.Error(), "undeclared route") || !strings.Contains(err.Error(), tc.wantKey) {
					t.Fatalf("compileRouteAuthority error = %q, want undeclared route naming %q", err.Error(), tc.wantKey)
				}
			})
		}
	})

	t.Run("NewRouter and hosted router init fail when an active route is omitted from manifest", func(t *testing.T) {
		omitted := maps.Clone(routeAuthorityManifest)
		delete(omitted, "GET /api/v1/system/info")
		if _, err := newRouterWithManifest(RouterConfig{ReleaseVersion: "manifest", Ready: manifestReady{}}, omitted); err == nil || !strings.Contains(err.Error(), "undeclared route GET /api/v1/system/info") {
			t.Fatalf("newRouterWithManifest with omitted route = %v, want undeclared route error", err)
		}

		hostedOmitted := maps.Clone(hostedPackageRouteAuthorityManifest)
		delete(hostedOmitted, "GET /mdm/v1/package-catalogue/{deliveryId}/{expires}/{signature}/package.pkg")
		if _, err := composePrivateHostedPackageRoutesWithManifest(http.NotFoundHandler(), "https://packages.example.test", &hostedRouteService{}, hostedOmitted); err == nil || !strings.Contains(err.Error(), "undeclared route") {
			t.Fatalf("composePrivateHostedPackageRoutesWithManifest with omitted route = %v, want undeclared route error", err)
		}
	})
}

// TestRouteAuthorityMiddlewareZeroRegressionsAcrossAuthClasses verifies that
// routeAuthorityBoundary causes zero spurious 403s for every auth class in
// routeAuthorityManifest (plus 404, SPA UI fallback, and 405), resolves the
// exact manifest entry into the request context, and is safe under -race.
func TestRouteAuthorityMiddlewareZeroRegressionsAcrossAuthClasses(t *testing.T) {
	t.Parallel()

	t.Run("every authority class resolves and passes through live middleware", func(t *testing.T) {
		type probeCase struct {
			name         string
			method       string
			routePattern string
			requestPath  string
			wantKind     routeAuthorityKind
			handler      func(http.HandlerFunc) http.Handler
		}
		cases := []probeCase{
			{name: "public health", method: http.MethodGet, routePattern: "/healthz", requestPath: "/healthz", wantKind: routePublic},
			{name: "public readiness", method: http.MethodGet, routePattern: "/readyz", requestPath: "/readyz", wantKind: routePublic},
			{name: "session wildcard", method: http.MethodPost, routePattern: "/fixture/wildcard", requestPath: "/fixture/wildcard", wantKind: routeSession},
			{name: "session read", method: http.MethodGet, routePattern: "/api/v1/session", requestPath: "/api/v1/session", wantKind: routeSession},
			{name: "session step-up", method: http.MethodPost, routePattern: "/api/v1/session/step-up/end", requestPath: "/api/v1/session/step-up/end", wantKind: routeSession},
			{name: "capability + read-scope", method: http.MethodGet, routePattern: "/api/v1/devices", requestPath: "/api/v1/devices", wantKind: routeCapability, handler: func(h http.HandlerFunc) http.Handler {
				return readScoped(apitoken.FleetRead, h, func(w http.ResponseWriter, r *http.Request, _ auth.Session) { h(w, r) })
			}},
			{name: "capability + explicit grant", method: http.MethodPost, routePattern: "/api/v1/mdm/filevault/devices/{deviceChannelId}/recovery-key/reveal", requestPath: "/api/v1/mdm/filevault/devices/ch-1/recovery-key/reveal", wantKind: routeCapability, handler: func(h http.HandlerFunc) http.Handler {
				return deviceSecretsOperation(authz.DeviceSecretsReveal, h)
			}},
			{name: "capability + owner agent", method: http.MethodPost, routePattern: "/api/v1/mdm/enrolments/{enrolmentId}/remote-operations", requestPath: "/api/v1/mdm/enrolments/11111111-1111-4111-8111-111111111111/remote-operations", wantKind: routeCapability, handler: func(h http.HandlerFunc) http.Handler {
				return agentOperation{"", h}
			}},
			{name: "multiple assignments", method: http.MethodPut, routePattern: "/api/v1/access/users/{userId}/assignments", requestPath: "/api/v1/access/users/11111111-1111-4111-8111-111111111111/assignments", wantKind: routeCapability, handler: func(h http.HandlerFunc) http.Handler { return agentOperation{authz.AccessMutate, h} }},
			{name: "mapping preview", method: http.MethodPost, routePattern: "/api/v1/scim/group-mappings/preview", requestPath: "/api/v1/scim/group-mappings/preview", wantKind: routeCapability, handler: func(h http.HandlerFunc) http.Handler { return agentOperation{authz.IdentityManage, h} }},
			{name: "mapping save", method: http.MethodPut, routePattern: "/api/v1/scim/group-mappings/{externalGroupId}", requestPath: "/api/v1/scim/group-mappings/lab", wantKind: routeCapability},
			{name: "recorded and projected gains", method: http.MethodGet, routePattern: "/api/v1/access/release-gains", requestPath: "/api/v1/access/release-gains", wantKind: routeStructural, handler: func(h http.HandlerFunc) http.Handler { return agentOperation{"", h} }},
			{name: "structural owner", method: http.MethodPost, routePattern: "/api/v1/policy/activate", requestPath: "/api/v1/policy/activate", wantKind: routeStructural, handler: func(h http.HandlerFunc) http.Handler {
				return agentOperation{authz.PolicyActivate, h}
			}},
			{name: "portal session", method: http.MethodPost, routePattern: "/api/v1/user-enrolment/profile", requestPath: "/api/v1/user-enrolment/profile", wantKind: routePortalSession},
			{name: "device enrolment", method: http.MethodPost, routePattern: "/agent/v1/enrollment/claims", requestPath: "/agent/v1/enrollment/claims", wantKind: routeDevice},
			{name: "device MDM mTLS checkin", method: http.MethodPut, routePattern: "/mdm/v1/checkin", requestPath: "/mdm/v1/checkin", wantKind: routeDevice},
			{name: "token scope", method: http.MethodPost, routePattern: "/api/v1/fleet-config/apply", requestPath: "/api/v1/fleet-config/apply", wantKind: routeToken},
			{name: "integration SCIM", method: http.MethodGet, routePattern: "/scim/v2/Users", requestPath: "/scim/v2/Users", wantKind: routeIntegration},
		}

		router := chi.NewRouter()
		var registry routeAuthorityRegistry
		router.Use(routeAuthorityBoundary(router, &registry))
		router.NotFound(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
		router.MethodNotAllowed(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusMethodNotAllowed) })

		var mu sync.Mutex
		observed := map[string]routeAuthorityEntry{}
		for _, tc := range cases {
			leaf := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				entry, ok := routeAuthorityFromContext(r.Context())
				if !ok {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				mu.Lock()
				observed[tc.name] = entry
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
			})
			var mounted http.Handler = leaf
			if tc.handler != nil {
				mounted = tc.handler(leaf)
			}
			if tc.routePattern == "/fixture/wildcard" {
				router.Handle(tc.routePattern, mounted)
			} else {
				router.Method(tc.method, tc.routePattern, mounted)
			}
		}

		var err error
		// No production route takes every method, so the wildcard is a fixture.
		manifest := maps.Clone(routeAuthorityManifest)
		manifest["ANY /fixture/wildcard"] = anySession
		registry, err = compileRouteAuthority(router, manifest)
		if err != nil {
			t.Fatalf("compileRouteAuthority: %v", err)
		}

		// Exercise concurrently to prove race safety under go test -race.
		var wg sync.WaitGroup
		for _, tc := range cases {
			wg.Add(1)
			go func(tc probeCase) {
				defer wg.Done()
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, httptest.NewRequest(tc.method, "https://manifest.example.test"+tc.requestPath, nil))
				if rec.Code != http.StatusNoContent {
					t.Errorf("%s (%s %s): status = %d, want 204", tc.name, tc.method, tc.requestPath, rec.Code)
				}
			}(tc)
		}
		wg.Wait()

		for _, tc := range cases {
			entry, ok := observed[tc.name]
			if !ok {
				t.Errorf("%s: handler did not observe resolved route authority", tc.name)
				continue
			}
			if entry.kind != tc.wantKind {
				t.Errorf("%s: resolved kind = %q, want %q", tc.name, entry.kind, tc.wantKind)
			}
		}

		// Non-matching path preserves NotFound / UI fallback; wrong method preserves 405.
		notFound := httptest.NewRecorder()
		router.ServeHTTP(notFound, httptest.NewRequest(http.MethodGet, "https://manifest.example.test/console/devices", nil))
		if notFound.Code != http.StatusTeapot {
			t.Fatalf("unmatched path status = %d, want 418 (NotFound/UI fallback)", notFound.Code)
		}
		methodNotAllowed := httptest.NewRecorder()
		router.ServeHTTP(methodNotAllowed, httptest.NewRequest(http.MethodDelete, "https://manifest.example.test/healthz", nil))
		if methodNotAllowed.Code != http.StatusMethodNotAllowed {
			t.Fatalf("wrong method status = %d, want 405", methodNotAllowed.Code)
		}
	})

	t.Run("live NewRouter and private hosted router serve public, fallback, and signed delivery cleanly", func(t *testing.T) {
		uiCalled := false
		router, err := NewRouter(RouterConfig{
			ReleaseVersion: "manifest",
			Ready:          manifestReady{},
			UI: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				uiCalled = true
				w.WriteHeader(http.StatusOK)
			}),
		})
		if err != nil {
			t.Fatalf("NewRouter: %v", err)
		}
		for _, path := range []string{"/healthz", "/readyz", "/readyz/database", "/api/v1/system/info", "/api/v1/openapi.json"} {
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://manifest.example.test"+path, nil))
			if rec.Code != http.StatusOK {
				t.Errorf("GET %s = %d, want 200", path, rec.Code)
			}
		}
		uiRec := httptest.NewRecorder()
		router.ServeHTTP(uiRec, httptest.NewRequest(http.MethodGet, "https://manifest.example.test/devices", nil))
		if uiRec.Code != http.StatusOK || !uiCalled {
			t.Fatalf("SPA fallback = %d (called=%v), want 200", uiRec.Code, uiCalled)
		}
		mnaRec := httptest.NewRecorder()
		router.ServeHTTP(mnaRec, httptest.NewRequest(http.MethodDelete, "https://manifest.example.test/healthz", nil))
		if mnaRec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("DELETE /healthz = %d, want 405", mnaRec.Code)
		}

		// Signed delivery route via ComposePrivateHostedPackageRoutes (no spurious 403).
		hosted, err := ComposePrivateHostedPackageRoutes(router, "https://packages.example.test", &hostedRouteService{
			manifest: []byte("<plist/>"),
		})
		if err != nil {
			t.Fatalf("ComposePrivateHostedPackageRoutes: %v", err)
		}
		hostedRec := hostedDo(hosted, http.MethodGet, hostedTestPath+"/manifest.plist", nil, nil)
		if hostedRec.Code != http.StatusOK {
			t.Fatalf("hosted signed delivery manifest = %d, want 200", hostedRec.Code)
		}
	})
}

// TestRouteAuthoritySeededFaultGate proves under -race that weakening ANY
// route's authority policy — deleting a manifest entry, downgrading any
// non-public route to unauthenticated, clearing capabilities, mismatching
// agent/grant/read-scope bindings, or weakening browser authority against the
// published inventory — deterministically triggers a failure.
func TestRouteAuthoritySeededFaultGate(t *testing.T) {
	t.Parallel()

	fullRouter := composeFullManifestRouter(t, fullManifestRouterConfig(t)).(chi.Router)
	registered, err := inspectMountedRoutes(fullRouter)
	if err != nil {
		t.Fatalf("inspectMountedRoutes: %v", err)
	}
	hosted := hostedRouter(t, &hostedRouteService{}).(chi.Routes)

	t.Run("seeded deletion of any route in routeAuthorityManifest fails init", func(t *testing.T) {
		startupBound := composeFullManifestRouter(t, oidcOnlyManifestConfig(t)).(chi.Router)
		covered := make(map[string]bool, len(routeAuthorityManifest))
		for _, composition := range []struct {
			name   string
			router chi.Router
		}{
			{"legacy", fullRouter},
			{"granted startup-bound OIDC", startupBound},
		} {
			// A deletion must be rejected in every composition that mounts the
			// route. Neither composition individually mounts the whole manifest.
			for key := range walkManifestRouter(t, composition.router) {
				mutated := maps.Clone(routeAuthorityManifest)
				delete(mutated, key)
				if _, err := compileRouteAuthority(composition.router, mutated); err == nil {
					t.Fatalf("%s: seeded deletion of %s was not rejected by compileRouteAuthority", composition.name, key)
				}
				covered[key] = true
			}
		}
		for key := range routeAuthorityManifest {
			if !covered[key] {
				t.Fatalf("no seeded deletion exercised manifest route %s", key)
			}
		}
		for key := range hostedPackageRouteAuthorityManifest {
			mutated := maps.Clone(hostedPackageRouteAuthorityManifest)
			delete(mutated, key)
			if _, err := compileRouteAuthorityWithOptions(hosted, mutated, false); err == nil {
				t.Fatalf("seeded deletion of hosted route %s was not rejected", key)
			}
		}
	})

	t.Run("seeded downgrade of any non-public route to unauthenticated fails init", func(t *testing.T) {
		for key, decl := range routeAuthorityManifest {
			if decl.kind == routePublic {
				continue
			}
			mutated := maps.Clone(routeAuthorityManifest)
			mutated[key] = unauthenticated
			if _, err := compileRouteAuthority(fullRouter, mutated); err == nil {
				t.Fatalf("seeded downgrade of %s (%s) to unauthenticated was not rejected", key, decl.kind)
			}
		}
		for key := range hostedPackageRouteAuthorityManifest {
			mutated := maps.Clone(hostedPackageRouteAuthorityManifest)
			mutated[key] = unauthenticated
			if _, err := compileRouteAuthorityWithOptions(hosted, mutated, false); err == nil {
				t.Fatalf("seeded downgrade of hosted route %s to unauthenticated was not rejected", key)
			}
		}
	})

	t.Run("seeded clearing of capabilities on any capability or token route fails init", func(t *testing.T) {
		for key, decl := range routeAuthorityManifest {
			if decl.kind != routeCapability && decl.kind != routeToken {
				continue
			}
			mutated := maps.Clone(routeAuthorityManifest)
			weakened := decl
			weakened.capabilities = nil
			mutated[key] = weakened
			if _, err := compileRouteAuthority(fullRouter, mutated); err == nil {
				t.Fatalf("seeded empty capabilities on %s (%s) was not rejected", key, decl.kind)
			}
		}
	})

	t.Run("seeded policy mismatch on every wrapped agent, granted, or read-scoped route fails init", func(t *testing.T) {
		for _, route := range registered {
			decl, ok := routeAuthorityManifest[route.key]
			if !ok {
				continue
			}
			if op, isAgent := route.leaf.(registeredAgentOperation); isAgent {
				mutated := maps.Clone(routeAuthorityManifest)
				weakened := decl
				if decl.agentOwnerOnly {
					weakened.agentOwnerOnly = false
				} else if decl.agentCapability != "" {
					weakened.agentCapability = alternativeCapability(decl.agentCapability)
				} else if op.agentCapability() == "" {
					// Structural owner-only agent route: weakening to a non-owner capability must fail.
					weakened = needs(authz.FleetRead)
				} else {
					weakened.capabilities = []authz.Capability{alternativeCapability(op.agentCapability())}
				}
				mutated[route.key] = weakened
				if _, err := compileRouteAuthority(fullRouter, mutated); err == nil {
					t.Fatalf("seeded agent capability mismatch on %s was not rejected", route.key)
				}
			}
			if _, isGranted := route.leaf.(interface{ agentGrant() apitoken.Scope }); isGranted {
				mutated := maps.Clone(routeAuthorityManifest)
				weakened := decl
				weakened.agentGrant = ""
				mutated[route.key] = weakened
				if _, err := compileRouteAuthority(fullRouter, mutated); err == nil {
					t.Fatalf("seeded explicit-grant removal on %s was not rejected", route.key)
				}
			}
			if _, isRead := route.leaf.(registeredReadScopeOperation); isRead {
				mutated := maps.Clone(routeAuthorityManifest)
				weakened := decl
				weakened.readScope = ""
				mutated[route.key] = weakened
				if _, err := compileRouteAuthority(fullRouter, mutated); err == nil {
					t.Fatalf("seeded read-scope removal on %s was not rejected", route.key)
				}
			}
		}
	})

	t.Run("seeded handler weakening fails both init validation and runtime middleware", func(t *testing.T) {
		inert := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("weakened handler executed despite authority policy refusal")
		})
		// 1. Replacing deviceSecretsOperation with plain agentOperation on a device-secrets route.
		{
			const key = "POST /api/v1/endpoint-secrets"
			router := chi.NewRouter()
			router.Method(http.MethodPost, "/api/v1/endpoint-secrets", agentOperation{authz.EndpointSecretsManage, inert})
			if _, err := compileRouteAuthority(router, routeAuthorityManifest); err == nil {
				t.Fatalf("plain agentOperation on explicit-grant route %s was not rejected at init", key)
			}
			// Runtime defense-in-depth inside serveAgentOperation.
			req := httptest.NewRequest(http.MethodPost, "https://manifest.example.test/api/v1/endpoint-secrets", nil)
			req.Header.Set("Authorization", "Bearer seeded-fault-token")
			req = req.WithContext(withRouteAuthority(req.Context(), routeAuthorityEntryFromManifest(key)))
			rec := httptest.NewRecorder()
			agentOperation{authz.EndpointSecretsManage, inert}.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("runtime plain agentOperation on %s = %d, want 403", key, rec.Code)
			}
		}

		// 2. Wrapping non-user routes in agentOperation fails both init and runtime.
		for _, key := range []string{
			"GET /healthz",
			"POST /agent/v1/device-facts",
			"GET /scim/v2/Users",
			"POST /api/v1/fleet-config/apply",
			"POST /api/v1/user-enrolment/profile",
		} {
			method, pattern, _ := strings.Cut(key, " ")
			router := chi.NewRouter()
			router.Method(method, pattern, agentOperation{authz.FleetRead, inert})
			if _, err := compileRouteAuthority(router, routeAuthorityManifest); err == nil {
				t.Fatalf("agentOperation on non-user route %s was not rejected at init", key)
			}
			req := httptest.NewRequest(method, "https://manifest.example.test"+pattern, nil)
			req.Header.Set("Authorization", "Bearer seeded-fault-token")
			req = req.WithContext(withRouteAuthority(req.Context(), routeAuthorityEntryFromManifest(key)))
			rec := httptest.NewRecorder()
			agentOperation{authz.FleetRead, inert}.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("runtime agentOperation on non-user route %s = %d, want 403", key, rec.Code)
			}
		}

		// 3. Mounting readScopedOperation on an undeclared read-scope route or wrong scope fails init & runtime.
		{
			const routeKey = "GET /api/v1/endpoint-secrets"
			rogueRead := readScoped(apitoken.FleetRead, inert, func(http.ResponseWriter, *http.Request, auth.Session) {
				t.Error("scoped handler executed on non-read-scoped route")
			})
			router := chi.NewRouter()
			router.Method(http.MethodGet, "/api/v1/endpoint-secrets", rogueRead)
			if _, err := compileRouteAuthority(router, routeAuthorityManifest); err == nil {
				t.Fatalf("readScopedOperation on %s was not rejected at init", routeKey)
			}
			req := httptest.NewRequest(http.MethodGet, "https://manifest.example.test/api/v1/endpoint-secrets", nil)
			req.Header.Set("Authorization", "Bearer seeded-fault-token")
			ctx := context.WithValue(req.Context(), readAuthorityKey{}, manifestReadScopeTokens{})
			ctx = withRouteAuthority(ctx, routeAuthorityEntryFromManifest(routeKey))
			rec := httptest.NewRecorder()
			rogueRead.ServeHTTP(rec, req.WithContext(ctx))
			if rec.Code != http.StatusForbidden {
				t.Fatalf("runtime readScopedOperation on %s = %d, want 403", routeKey, rec.Code)
			}
		}

		// 4. Recovery capability ManageAuthenticators injected into general route fails init.
		{
			mutated := maps.Clone(routeAuthorityManifest)
			mutated["GET /api/v1/devices"] = needs(authz.ManageAuthenticators)
			if _, err := compileRouteAuthority(fullRouter, mutated); err == nil {
				t.Fatal("ManageAuthenticators on general capability route was not rejected")
			}
		}

		// 5. Namespace authority downgrades fail init.
		for key, weakened := range map[string]routeAuthority{
			"GET /scim/v2/Users":                                       needs(authz.AccessRead),
			"POST /agent/v1/device-facts":                              anySession,
			"GET /api/v1/agent/commands":                               needs(authz.CommandsRead),
			"PUT /mdm/v1/checkin":                                      integrationCredential,
			"GET /MDMServiceConfig":                                    anySession,
			"POST /api/v1/mdm/apps-catalogue/locations/{unitId}/renew": unauthenticated,
		} {
			mutated := maps.Clone(routeAuthorityManifest)
			mutated[key] = weakened
			if _, err := compileRouteAuthority(fullRouter, mutated); err == nil {
				t.Fatalf("seeded namespace downgrade on %s was not rejected", key)
			}
		}
	})

	t.Run("seeded faults fail end-to-end NewRouter init across auth classes", func(t *testing.T) {
		baseConfig := oidcOnlyManifestConfig(t)
		for name, mutate := range map[string]func(map[string]routeAuthority){
			"delete capability route": func(m map[string]routeAuthority) { delete(m, "GET /api/v1/devices") },
			"downgrade structural owner to public": func(m map[string]routeAuthority) {
				m["POST /api/v1/policy/activate"] = unauthenticated
			},
			"downgrade SCIM integration to public": func(m map[string]routeAuthority) {
				m["GET /scim/v2/Users"] = unauthenticated
			},
			"downgrade MDM checkin to public": func(m map[string]routeAuthority) {
				m["PUT /mdm/v1/checkin"] = unauthenticated
			},
			"strip explicit device-secrets grant": func(m map[string]routeAuthority) {
				decl := m["POST /api/v1/endpoint-secrets"]
				decl.agentGrant = ""
				m["POST /api/v1/endpoint-secrets"] = decl
			},
			"mismatch agent capability": func(m map[string]routeAuthority) {
				m["POST /api/v1/operations"] = needs(authz.FleetRead)
			},
			"clear token scope capabilities": func(m map[string]routeAuthority) {
				m["POST /api/v1/mcp"] = routeAuthority{kind: routeToken}
			},
		} {
			t.Run(name, func(t *testing.T) {
				mutated := maps.Clone(routeAuthorityManifest)
				mutate(mutated)
				if _, err := newRouterWithManifest(baseConfig, mutated); err == nil {
					t.Fatalf("newRouterWithManifest accepted seeded fault %q", name)
				}
			})
		}
	})

	t.Run("weakening any human route browser authority triggers published inventory mismatch", func(t *testing.T) {
		inventory := loadFullBrowserAuthorityInventory(t)
		if len(inventory) == 0 {
			t.Fatal("loaded empty published browser authority inventory")
		}
		for key, expected := range inventory {
			decl, ok := routeAuthorityManifest[key]
			if !ok {
				t.Fatalf("published inventory route %s missing from routeAuthorityManifest", key)
			}
			if !browserAuthorityMatchesInventory(decl, expected) {
				t.Fatalf("baseline route %s disagrees with published inventory", key)
			}
			var weakened routeAuthority
			switch decl.kind {
			case routeStructural:
				weakened = anySession
			case routeCapability:
				weakened = needs(alternativeCapability(decl.capabilities[0]))
			case routeSession:
				weakened = unauthenticated
			default:
				weakened = unauthenticated
			}
			if browserAuthorityMatchesInventory(weakened, expected) {
				t.Fatalf("seeded weakening of %s (%s -> %s) escaped published inventory check", key, decl.kind, weakened.kind)
			}
		}
	})
}

func routeAuthorityEntryFromManifest(key string) routeAuthorityEntry {
	decl := routeAuthorityManifest[key]
	return routeAuthorityEntry{
		key:             key,
		kind:            decl.kind,
		capabilities:    slices.Clone(decl.capabilities),
		agentOwnerOnly:  decl.agentOwnerOnly,
		agentCapability: decl.agentCapability,
		agentGrant:      decl.agentGrant,
		readScope:       decl.readScope,
	}
}

func alternativeCapability(current authz.Capability) authz.Capability {
	if current == authz.FleetRead {
		return authz.PolicyRead
	}
	return authz.FleetRead
}

type publishedBrowserAuthority struct {
	kind         string
	capabilities string
}

func loadFullBrowserAuthorityInventory(t *testing.T) map[string]publishedBrowserAuthority {
	t.Helper()
	inventory := map[string]publishedBrowserAuthority{}
	read := func(file *os.File, err error) {
		if err != nil {
			t.Fatalf("open inventory: %v", err)
		}
		defer func() { _ = file.Close() }()
		reader := csv.NewReader(file)
		reader.FieldsPerRecord = 6
		rows, err := reader.ReadAll()
		if err != nil {
			t.Fatalf("read %s: %v", file.Name(), err)
		}
		for _, row := range rows[1:] {
			key := row[0] + " " + row[1]
			inventory[key] = publishedBrowserAuthority{kind: row[3], capabilities: row[4]}
		}
	}
	read(os.Open("../../docs/agent-credential-routes.csv"))
	read(os.Open("testdata/legacy-agent-credential-routes.csv"))
	return inventory
}

func browserAuthorityMatchesInventory(decl routeAuthority, expected publishedBrowserAuthority) bool {
	caps := make([]string, 0, len(decl.capabilities))
	for _, cap := range decl.capabilities {
		caps = append(caps, string(cap))
	}
	return string(decl.kind) == expected.kind && strings.Join(caps, " ") == expected.capabilities
}
