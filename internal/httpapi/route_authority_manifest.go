package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
)

// routeAuthorityKind classifies who may reach a route.
type routeAuthorityKind string

const (
	// routeCapability: a browser session holding at least one listed
	// capability (any one of them, depending on the request kind or body).
	routeCapability routeAuthorityKind = "capability"
	// routeStructural: a built-in preset predicate, which no capability
	// or custom role alone satisfies.
	routeStructural routeAuthorityKind = "structural"
	// routeSession: any authenticated general browser session; no capability.
	routeSession routeAuthorityKind = "session"
	// routePortalSession: the enrolment page session, not a console session.
	routePortalSession routeAuthorityKind = "portal-session"
	// routeDevice: a device, agent or MDM protocol principal; human roles
	// never apply.
	routeDevice routeAuthorityKind = "device"
	// routeToken: an API token whose scope names the capability; the
	// minter's authority is re-checked at use.
	routeToken routeAuthorityKind = "token"
	// routeIntegration: a non-human integration credential (SCIM bearer,
	// mirror materialiser credential); human roles never apply.
	routeIntegration routeAuthorityKind = "integration"
	// routeSignedDelivery: an expiring, resource-specific URL signature bound
	// to a delivery, revision, enrolment and generation with current delivery
	// authority; no session or human capability.
	routeSignedDelivery routeAuthorityKind = "signed-delivery"
	// routePublic: unauthenticated, or an authentication ceremony.
	routePublic routeAuthorityKind = "public"
)

// routeAuthority declares a route's authoritative access policy.
// An explicitly different structural bearer path, delegated agent
// capability, explicit agent grant, or read-only token scope is recorded
// beside the browser authority so router initialisation and live middleware
// enforce them together.
type routeAuthority struct {
	kind            routeAuthorityKind
	capabilities    []authz.Capability
	anyOf           []auth.Requirement
	agentStructural bool
	agentCapability authz.Capability
	agentGrant      apitoken.Scope
	readScope       apitoken.Scope
	// personOnly says why only a person may use a console route. A console route
	// without it admits an Owner's or Admin's agent credential within the
	// issuer's current rights: see agentAdmission.
	personOnly personOnlyReason
}

// personOnlyReason is the published agent_gap value of a person-only route.
type personOnlyReason string

const (
	// personBrowserSession: the route is about the browser session itself.
	personBrowserSession personOnlyReason = "session"
	// personIdentityBinding: the route changes who the identity provider lets in,
	// or gives out the secret the provider signs in with.
	personIdentityBinding personOnlyReason = "identity-binding"
	// personApprovesAgent: the route is a person's approval of an agent's request.
	personApprovesAgent personOnlyReason = "person-approval"
	// The person approving a staged configuration authorises its later publication.
	personRolloutApproval personOnlyReason = "rollout-approval"
	// The queue records emergency browser use and the Owner's acknowledgement.
	personEmergencyAccess personOnlyReason = "emergency-access"
)

func needs(capabilities ...authz.Capability) routeAuthority {
	return routeAuthority{kind: routeCapability, capabilities: capabilities}
}

func needsWithStructuralAgent(capabilities ...authz.Capability) routeAuthority {
	return routeAuthority{kind: routeCapability, capabilities: capabilities, agentStructural: true}
}

// administrative requires a fleet-wide Owner or Admin assignment carrying
// every listed capability. A custom role is never sufficient.
func administrative(capabilities ...authz.Capability) routeAuthority {
	return routeAuthority{kind: routeStructural, capabilities: capabilities,
		anyOf: []auth.Requirement{reqPresets(authz.AdministrativePresets(), capabilities...)}}
}

func tokenScope(capabilities ...authz.Capability) routeAuthority {
	return routeAuthority{kind: routeToken, capabilities: capabilities}
}

func (authority routeAuthority) withAgentCapability(capability authz.Capability) routeAuthority {
	authority.agentCapability = capability
	return authority
}

func (authority routeAuthority) withAgentGrant(grant apitoken.Scope) routeAuthority {
	authority.agentGrant = grant
	return authority
}

func (authority routeAuthority) forPersonOnly(reason personOnlyReason) routeAuthority {
	authority.personOnly = reason
	return authority
}

func (authority routeAuthority) withReadScope(scope apitoken.Scope) routeAuthority {
	authority.readScope = scope
	return authority
}

// withAnyOf declares the exact complete-assignment alternatives for a governed
// route. Each clause is an AND on one role assignment; multi-capability routes
// must declare explicit clauses so they never silently OR capabilities.
func (authority routeAuthority) withAnyOf(clauses ...auth.Requirement) routeAuthority {
	authority.anyOf = clauses
	return authority
}

func reqAll(capabilities ...authz.Capability) auth.Requirement {
	return auth.Requirement{All: capabilities}
}

func reqPresets(presets []authz.Role, capabilities ...authz.Capability) auth.Requirement {
	return auth.Requirement{All: capabilities, Presets: presets}
}

func buildRouteOperation(key string, decl routeAuthority) auth.Operation {
	switch decl.kind {
	case routeCapability, routeStructural, routeToken:
	default:
		return auth.Operation{}
	}
	personOnly := decl.personOnly != ""
	if len(decl.anyOf) > 0 {
		clauses := make([]auth.Requirement, len(decl.anyOf))
		for i, req := range decl.anyOf {
			clauses[i] = auth.Requirement{
				All:        slices.Clone(req.All),
				Presets:    slices.Clone(req.Presets),
				PersonOnly: req.PersonOnly || personOnly,
				Fresh:      req.Fresh,
			}
		}
		return auth.Operation{Key: key, AnyOf: clauses}
	}
	switch decl.kind {
	case routeCapability:
		return auth.Operation{
			Key:   key,
			AnyOf: []auth.Requirement{{All: slices.Clone(decl.capabilities), PersonOnly: personOnly}},
		}
	case routeStructural:
		return auth.Operation{
			Key:   key,
			AnyOf: []auth.Requirement{{All: slices.Clone(decl.capabilities), Presets: authz.StructuralOwnerPresets(), PersonOnly: personOnly}},
		}
	case routeToken:
		return auth.Operation{
			Key:   key,
			AnyOf: []auth.Requirement{{All: slices.Clone(decl.capabilities)}},
		}
	default:
		return auth.Operation{}
	}
}

var (
	anySession            = routeAuthority{kind: routeSession}
	browserSessionOnly    = anySession.forPersonOnly(personBrowserSession)
	portalSession         = routeAuthority{kind: routePortalSession}
	devicePrincipal       = routeAuthority{kind: routeDevice}
	unauthenticated       = routeAuthority{kind: routePublic}
	integrationCredential = routeAuthority{kind: routeIntegration}
	signedDelivery        = routeAuthority{kind: routeSignedDelivery}
)

// routeAuthorityPublicAllowlist is the closed set of routes permitted to
// declare routePublic. Downgrading any other route to unauthenticated fails
// router initialisation deterministically.
var routeAuthorityPublicAllowlist = map[string]bool{
	"GET /healthz":                             true,
	"GET /readyz":                              true,
	"GET /readyz/database":                     true,
	"GET /api/v1/system/info":                  true,
	"GET /api/v1/openapi.json":                 true,
	"GET /api/v1/auth/oidc/callback":           true,
	"GET /api/v1/auth/oidc/start":              true,
	"GET /api/v1/user-enrolment":               true,
	"GET /api/v1/user-enrolment/sign-in":       true,
	"GET /api/v1/user-enrolment/callback":      true, // OIDC attempt and browser correlation required
	"POST /api/v1/user-enrolment/link-profile": true, // body-carried link; portal session checked when the link requires it
}

var errRouteAuthorityDenied = errors.New("route authority policy denied request")

type routeAuthorityContextKey struct{}

// routeMatchContextKey carries the chi route context of the boundary's own
// match, so later boundaries can read path parameters before routing fills them.
type routeMatchContextKey struct{}

// routeAuthorityEntry is the immutable, compiled authority policy attached to
// every matched HTTP request context by routeAuthorityBoundary.
type routeAuthorityEntry struct {
	key             string
	kind            routeAuthorityKind
	capabilities    []authz.Capability
	operation       auth.Operation
	agentStructural bool
	agentCapability authz.Capability
	agentGrant      apitoken.Scope
	readScope       apitoken.Scope
	// defaultAgent marks a console route whose handler declares no agent
	// operation: admitDefaultAgent admits a credential with agentDefault.
	defaultAgent bool
	agentDefault authz.Capability
}

func (entry routeAuthorityEntry) allowsAgent(capability authz.Capability, grant apitoken.Scope) bool {
	switch entry.kind {
	case routeCapability, routeStructural, routeSession:
	default:
		return false
	}
	if entry.agentGrant != grant {
		return false
	}
	if entry.agentStructural {
		return capability == ""
	}
	if entry.agentCapability != "" {
		return capability == entry.agentCapability
	}
	switch entry.kind {
	case routeCapability:
		return capability != "" && slices.Contains(entry.capabilities, capability)
	case routeStructural:
		if len(entry.capabilities) > 0 {
			return capability != "" && slices.Contains(entry.capabilities, capability)
		}
		return capability == ""
	default:
		return false
	}
}

func (entry routeAuthorityEntry) allowsReadScope(scope apitoken.Scope, capability authz.Capability) bool {
	if entry.kind != routeCapability || entry.readScope == "" || entry.readScope != scope {
		return false
	}
	expected, ok := apitoken.CapabilityForScope(scope)
	return ok && expected == capability && slices.Contains(entry.capabilities, capability)
}

// agentAdmission is the one rule for which console routes an agent credential
// reaches, and with which capability its issuer must hold. A handler that
// declares its own agent operation, which a route with an opt-in permission, a
// read scope or a choice of capabilities needs, decides both. Any other
// capability or structural route admits a credential under the authority it declares
// for a person, unless the manifest keeps it person-only. ok is false for a
// route no credential reaches.
func agentAdmission(decl routeAuthority, leaf http.Handler) (capability authz.Capability, grant apitoken.Scope, ok bool, err error) {
	if op, declared := leaf.(registeredAgentOperation); declared {
		if decl.personOnly != "" {
			return "", "", false, errors.New("a person-only route is mounted as an agent operation")
		}
		if granted, isGranted := leaf.(interface{ agentGrant() apitoken.Scope }); isGranted {
			grant = granted.agentGrant()
		}
		return op.agentCapability(), grant, true, nil
	}
	// A route with an opt-in permission stays closed until its handler checks it.
	if decl.personOnly != "" || decl.agentGrant != "" || (decl.kind != routeCapability && decl.kind != routeStructural) {
		return "", "", false, nil
	}
	if len(decl.capabilities) > 1 {
		return "", "", false, errors.New("a route with several capabilities must mount an agent operation or be person-only")
	}
	if len(decl.capabilities) == 1 {
		capability = decl.capabilities[0]
	}
	return capability, "", true, nil
}

func withRouteAuthority(ctx context.Context, entry routeAuthorityEntry) context.Context {
	return context.WithValue(ctx, routeAuthorityContextKey{}, entry)
}

func routeAuthorityFromContext(ctx context.Context) (routeAuthorityEntry, bool) {
	entry, ok := ctx.Value(routeAuthorityContextKey{}).(routeAuthorityEntry)
	return entry, ok
}

// routeMatchFromContext returns the path parameters of the matched route.
func routeMatchFromContext(ctx context.Context) (*chi.Context, bool) {
	match, ok := ctx.Value(routeMatchContextKey{}).(*chi.Context)
	return match, ok && match != nil
}

// routeAuthorityRegistry is the frozen per-router lookup table compiled from
// the mounted chi route tree and its manifest at router initialisation.
type routeAuthorityRegistry struct {
	ready bool
	exact map[string]routeAuthorityEntry
	any   map[string]routeAuthorityEntry
}

func (registry *routeAuthorityRegistry) lookup(method, pattern string) (routeAuthorityEntry, bool) {
	if registry == nil || !registry.ready {
		return routeAuthorityEntry{}, false
	}
	if entry, ok := registry.exact[method+" "+pattern]; ok {
		return entry, true
	}
	if entry, ok := registry.any[pattern]; ok {
		return entry, true
	}
	return routeAuthorityEntry{}, false
}

type mountedRouteRegistration struct {
	method  string
	pattern string
	key     string
	leaf    http.Handler
}

// inspectMountedRoutes walks the final chi route tree without invoking any
// handler. Wildcard leaf markers ("*") are preserved as "ANY" while subrouter
// mount markers are traversed into their child routes.
func inspectMountedRoutes(routes chi.Routes) ([]mountedRouteRegistration, error) {
	if routes == nil {
		return nil, errors.New("route authority: chi routes are required")
	}
	var registered []mountedRouteRegistration
	var walk func(chi.Routes, string)
	walk = func(current chi.Routes, prefix string) {
		for _, route := range current.Routes() {
			pattern := prefix + route.Pattern
			methods := make([]string, 0, len(route.Handlers))
			for method := range route.Handlers {
				methods = append(methods, method)
			}
			sort.Strings(methods)
			for _, method := range methods {
				leaf := route.Handlers[method]
				if method == "*" {
					if route.SubRoutes != nil {
						continue
					}
					method = "ANY"
				}
				if chain, ok := leaf.(*chi.ChainHandler); ok {
					leaf = chain.Endpoint
				}
				normalized := strings.ReplaceAll(pattern, "/*/", "/")
				registered = append(registered, mountedRouteRegistration{
					method:  method,
					pattern: normalized,
					key:     method + " " + normalized,
					leaf:    leaf,
				})
			}
			if route.SubRoutes != nil {
				walk(route.SubRoutes, pattern)
			}
		}
	}
	walk(routes, "")
	sort.SliceStable(registered, func(i, j int) bool {
		if registered[i].pattern != registered[j].pattern {
			return registered[i].pattern < registered[j].pattern
		}
		iAny := registered[i].method == "ANY"
		jAny := registered[j].method == "ANY"
		if iAny != jAny {
			return iAny
		}
		return registered[i].method < registered[j].method
	})
	return registered, nil
}

func validAgentGrantScope(grant apitoken.Scope) bool {
	return grant == apitoken.AgentDeviceSecrets || grant == apitoken.AgentEnrolmentProfiles || grant == apitoken.AgentEnrolmentPreauthorizations
}

func validateManifestDeclaration(key string, decl routeAuthority, allowPublic bool) error {
	method, pattern, ok := strings.Cut(key, " ")
	if !ok || method == "" || !strings.HasPrefix(pattern, "/") {
		return fmt.Errorf("invalid manifest route key %q", key)
	}
	seenCapabilities := make(map[authz.Capability]bool, len(decl.capabilities))
	for _, capability := range decl.capabilities {
		if !authz.ValidCapability(capability) {
			return fmt.Errorf("%s: %q is not a closed authz capability", key, capability)
		}
		if seenCapabilities[capability] {
			return fmt.Errorf("%s: duplicate capability %q", key, capability)
		}
		seenCapabilities[capability] = true
	}
	if decl.agentStructural && decl.agentCapability != "" {
		return fmt.Errorf("%s: agentStructural and agentCapability cannot both be set", key)
	}
	if decl.agentCapability != "" {
		if !authz.ValidCapability(decl.agentCapability) {
			return fmt.Errorf("%s: invalid agent capability %q", key, decl.agentCapability)
		}
	}
	if decl.agentGrant != "" {
		if !validAgentGrantScope(decl.agentGrant) {
			return fmt.Errorf("%s: unknown explicit agent grant %q", key, decl.agentGrant)
		}
		if decl.kind != routeCapability && decl.kind != routeStructural {
			return fmt.Errorf("%s: explicit agent grant is only valid on capability or structural routes", key)
		}
	}
	if decl.readScope != "" {
		if decl.kind != routeCapability {
			return fmt.Errorf("%s: read scope %q requires capability route authority", key, decl.readScope)
		}
		scopeCapability, valid := apitoken.CapabilityForScope(decl.readScope)
		if !valid || !slices.Contains(decl.capabilities, scopeCapability) {
			return fmt.Errorf("%s: read scope %q does not match declared capabilities %v", key, decl.readScope, decl.capabilities)
		}
	}
	if decl.personOnly != "" {
		if decl.kind != routeCapability && decl.kind != routeStructural && decl.kind != routeSession {
			return fmt.Errorf("%s: only a console route can be person-only", key)
		}
		if decl.agentStructural || decl.agentCapability != "" || decl.agentGrant != "" || decl.readScope != "" {
			return fmt.Errorf("%s: a person-only route cannot declare a credential's authority", key)
		}
	}
	switch decl.kind {
	case routeCapability:
		if len(decl.capabilities) == 0 {
			return fmt.Errorf("%s: capability route must declare at least one capability", key)
		}
	case routeToken:
		if len(decl.capabilities) == 0 {
			return fmt.Errorf("%s: token route must declare at least one capability", key)
		}
		if decl.agentStructural || decl.agentCapability != "" {
			return fmt.Errorf("%s: token route cannot declare agent delegation", key)
		}
	case routeStructural:
		if decl.agentStructural {
			return fmt.Errorf("%s: structural route cannot set agentStructural", key)
		}
	case routeSession:
		if len(decl.capabilities) != 0 || len(decl.anyOf) != 0 || decl.agentStructural {
			return fmt.Errorf("%s: session route takes no browser capability, operation clause or agentStructural", key)
		}
	case routePublic:
		if len(decl.capabilities) != 0 || len(decl.anyOf) != 0 || decl.agentStructural || decl.agentCapability != "" {
			return fmt.Errorf("%s: public route takes no capability, operation clause or agent delegation", key)
		}
		if !allowPublic || !routeAuthorityPublicAllowlist[key] {
			return fmt.Errorf("%s: public authority is not allowlisted for this route", key)
		}
	case routePortalSession, routeDevice, routeIntegration, routeSignedDelivery:
		if len(decl.capabilities) != 0 || len(decl.anyOf) != 0 || decl.agentStructural || decl.agentCapability != "" {
			return fmt.Errorf("%s: %s route takes no capability, operation clause or agent delegation", key, decl.kind)
		}
	default:
		return fmt.Errorf("%s: unknown authority kind %q", key, decl.kind)
	}
	if decl.kind == routeCapability || decl.kind == routeStructural || decl.kind == routeToken {
		if len(decl.capabilities) > 1 && len(decl.anyOf) == 0 {
			return fmt.Errorf("%s: multi-capability route must declare explicit withAnyOf clauses", key)
		}
		if len(decl.anyOf) > 0 {
			referenced := make(map[authz.Capability]bool, len(decl.capabilities))
			for idx, clause := range decl.anyOf {
				if len(clause.All) == 0 && len(clause.Presets) == 0 {
					return fmt.Errorf("%s: withAnyOf clause %d is empty", key, idx)
				}
				if decl.kind == routeStructural && len(decl.capabilities) == 0 && len(clause.Presets) == 0 {
					return fmt.Errorf("%s: structural route withAnyOf clause %d must name presets", key, idx)
				}
				for _, capability := range clause.All {
					if !authz.ValidCapability(capability) {
						return fmt.Errorf("%s: withAnyOf clause %d has invalid capability %q", key, idx, capability)
					}
					referenced[capability] = true
				}
				for _, preset := range clause.Presets {
					if !authz.ValidRole(preset) {
						return fmt.Errorf("%s: withAnyOf clause %d has invalid preset %q", key, idx, preset)
					}
				}
			}
			for _, capability := range decl.capabilities {
				if !referenced[capability] {
					return fmt.Errorf("%s: declared capability %q is absent from withAnyOf clauses", key, capability)
				}
			}
		}
	}
	if err := validateRouteNamespaceAuthority(key, pattern, decl.kind); err != nil {
		return err
	}
	return nil
}

func validateRouteNamespaceAuthority(key, pattern string, kind routeAuthorityKind) error {
	switch {
	case strings.HasPrefix(pattern, "/scim/v2/"):
		if kind != routeIntegration {
			return fmt.Errorf("%s: SCIM route must declare %s authority, got %s", key, routeIntegration, kind)
		}
	case strings.HasPrefix(pattern, "/mdm/v1/package-catalogue/"):
		if kind != routeSignedDelivery {
			return fmt.Errorf("%s: hosted package route must declare %s authority, got %s", key, routeSignedDelivery, kind)
		}
	case strings.HasPrefix(pattern, "/agent/v1/"),
		strings.HasPrefix(pattern, "/api/v1/agent/"),
		strings.HasPrefix(pattern, "/mdm/v1/"),
		pattern == "/MDMServiceConfig", pattern == "/.well-known/com.apple.remotemanagement":
		if kind != routeDevice {
			return fmt.Errorf("%s: device or MDM route must declare %s authority, got %s", key, routeDevice, kind)
		}
	}
	return nil
}

func validateRouteHandlerPolicy(key string, decl routeAuthority, leaf http.Handler) error {
	entry := routeAuthorityEntry{
		key:             key,
		kind:            decl.kind,
		capabilities:    decl.capabilities,
		agentStructural: decl.agentStructural,
		agentCapability: decl.agentCapability,
		agentGrant:      decl.agentGrant,
		readScope:       decl.readScope,
	}
	agentOp, isAgent := leaf.(registeredAgentOperation)
	grantedOp, isGranted := leaf.(interface{ agentGrant() apitoken.Scope })
	readOp, isReadScope := leaf.(registeredReadScopeOperation)

	if isGranted {
		if !isAgent {
			return fmt.Errorf("%s: granted agent operation must also declare its agent capability", key)
		}
		if !validAgentGrantScope(grantedOp.agentGrant()) {
			return fmt.Errorf("%s: unknown mounted agent grant %q", key, grantedOp.agentGrant())
		}
	}
	if isAgent {
		var mountedGrant apitoken.Scope
		if isGranted {
			mountedGrant = grantedOp.agentGrant()
		}
		if !entry.allowsAgent(agentOp.agentCapability(), mountedGrant) {
			return fmt.Errorf("%s: mounted agent policy (capability=%q grant=%q) conflicts with manifest (kind=%s capabilities=%v agentCapability=%q agentGrant=%q agentStructural=%t)",
				key, agentOp.agentCapability(), mountedGrant, decl.kind, decl.capabilities, decl.agentCapability, decl.agentGrant, decl.agentStructural)
		}
	} else if decl.agentStructural || decl.agentCapability != "" {
		return fmt.Errorf("%s: manifest declares agent delegation (agentStructural=%t agentCapability=%q) but handler is not an agent operation",
			key, decl.agentStructural, decl.agentCapability)
	}
	if isReadScope {
		if !isAgent {
			return fmt.Errorf("%s: read-scoped handler must also wrap agent operation", key)
		}
		if !entry.allowsReadScope(readOp.readScope(), agentOp.agentCapability()) {
			return fmt.Errorf("%s: mounted read scope %q (capability=%q) conflicts with manifest (kind=%s capabilities=%v readScope=%q)",
				key, readOp.readScope(), agentOp.agentCapability(), decl.kind, decl.capabilities, decl.readScope)
		}
	} else if decl.readScope != "" {
		return fmt.Errorf("%s: manifest declares read scope %q but handler is not read-scoped", key, decl.readScope)
	}
	if _, _, _, err := agentAdmission(decl, leaf); err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	return nil
}

// compileRouteAuthority validates every manifest entry and every mounted route
// on router, returning an immutable lookup table for routeAuthorityBoundary.
// Any undeclared route, duplicate registration, invalid manifest declaration,
// or handler/manifest policy mismatch fails router initialisation deterministically.
func compileRouteAuthority(routes chi.Routes, manifest map[string]routeAuthority) (routeAuthorityRegistry, error) {
	return compileRouteAuthorityWithOptions(routes, manifest, true)
}

func compileRouteAuthorityWithOptions(routes chi.Routes, manifest map[string]routeAuthority, allowPublic bool) (routeAuthorityRegistry, error) {
	if len(manifest) == 0 {
		return routeAuthorityRegistry{}, errors.New("route authority manifest: manifest is empty")
	}
	keys := make([]string, 0, len(manifest))
	for key := range manifest {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if err := validateManifestDeclaration(key, manifest[key], allowPublic); err != nil {
			return routeAuthorityRegistry{}, fmt.Errorf("route authority manifest: %w", err)
		}
	}

	registered, err := inspectMountedRoutes(routes)
	if err != nil {
		return routeAuthorityRegistry{}, err
	}
	if len(registered) == 0 {
		return routeAuthorityRegistry{}, errors.New("route authority manifest: router mounts no routes")
	}

	allMethods := map[string]bool{}
	for _, route := range registered {
		if route.method == "ANY" {
			allMethods[route.pattern] = true
		}
	}

	registry := routeAuthorityRegistry{
		ready: true,
		exact: make(map[string]routeAuthorityEntry, len(registered)),
		any:   make(map[string]routeAuthorityEntry),
	}
	seen := make(map[string]bool, len(registered))
	for _, route := range registered {
		if route.method != "ANY" && allMethods[route.pattern] {
			decl, ok := manifest[route.key]
			if !ok {
				decl, ok = manifest["ANY "+route.pattern]
			}
			if !ok {
				return routeAuthorityRegistry{}, fmt.Errorf("route authority manifest: undeclared route %s", route.key)
			}
			if err := validateRouteHandlerPolicy(route.key, decl, route.leaf); err != nil {
				return routeAuthorityRegistry{}, fmt.Errorf("route authority manifest: policy mismatch on %w", err)
			}
			continue
		}
		if seen[route.key] {
			return routeAuthorityRegistry{}, fmt.Errorf("route authority manifest: duplicate route %s", route.key)
		}
		seen[route.key] = true

		decl, ok := manifest[route.key]
		if !ok {
			return routeAuthorityRegistry{}, fmt.Errorf("route authority manifest: undeclared route %s", route.key)
		}
		if err := validateRouteHandlerPolicy(route.key, decl, route.leaf); err != nil {
			return routeAuthorityRegistry{}, fmt.Errorf("route authority manifest: policy mismatch on %w", err)
		}
		entry := routeAuthorityEntry{
			key:             route.key,
			kind:            decl.kind,
			capabilities:    slices.Clone(decl.capabilities),
			operation:       buildRouteOperation(route.key, decl),
			agentStructural: decl.agentStructural,
			agentCapability: decl.agentCapability,
			agentGrant:      decl.agentGrant,
			readScope:       decl.readScope,
		}
		if _, declared := route.leaf.(registeredAgentOperation); !declared {
			if entry.agentDefault, _, entry.defaultAgent, err = agentAdmission(decl, route.leaf); err != nil {
				return routeAuthorityRegistry{}, fmt.Errorf("route authority manifest: %s: %w", route.key, err)
			}
		}
		if route.method == "ANY" {
			registry.any[route.pattern] = entry
		} else {
			registry.exact[route.key] = entry
		}
	}
	return registry, nil
}

// routeAuthorityBoundary enforces the compiled route authority manifest on
// every matched HTTP request. Requests that match no route (404 / SPA fallback
// / 405) pass through to chi's normal handlers; any matched route absent from
// the frozen registry, or any uninitialized registry, fails closed with 403.
func routeAuthorityBoundary(routes chi.Routes, registry *routeAuthorityRegistry) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if registry == nil || !registry.ready {
				writeFailure(writer, FailureSet{Authorization: errRouteAuthorityDenied})
				return
			}
			var routePath, method string
			if rctx := chi.RouteContext(request.Context()); rctx != nil {
				routePath = rctx.RoutePath
				method = rctx.RouteMethod
			}
			if routePath == "" {
				if request.URL != nil {
					if request.URL.RawPath != "" {
						routePath = request.URL.RawPath
					} else {
						routePath = request.URL.Path
					}
				}
				if routePath == "" {
					routePath = "/"
				}
			}
			if method == "" {
				method = request.Method
			}
			probe := chi.NewRouteContext()
			pattern := routes.Find(probe, method, routePath)
			if pattern == "" {
				next.ServeHTTP(writer, request)
				return
			}
			normalized := strings.ReplaceAll(pattern, "/*/", "/")
			entry, ok := registry.lookup(method, normalized)
			if !ok {
				writeFailure(writer, FailureSet{Authorization: errRouteAuthorityDenied})
				return
			}
			ctx := context.WithValue(withRouteAuthority(request.Context(), entry), routeMatchContextKey{}, probe)
			if entry.operation.Key != "" {
				plan := devicescope.PlanRoute(devicescope.Route{
					Key:      entry.key,
					Governed: entry.kind == routeCapability || entry.kind == routeStructural,
					Param:    probe.URLParam,
				})
				switch {
				case plan.Target.Kind != devicescope.TargetNone:
					ctx = auth.WithOperation(ctx, entry.operation, plan.Target)
				case plan.Outcome == devicescope.CheckBody || plan.Outcome == devicescope.Narrow:
					// Body-targeted and narrowed list routes attach targets or
					// narrowing at deviceGroupScopeBoundary and check targets in
					// the service; do not treat them as global before decoding.
				default:
					ctx = auth.WithOperation(ctx, entry.operation)
				}
			}
			next.ServeHTTP(writer, request.WithContext(ctx))
		})
	}
}

// admitDefaultAgent admits an agent credential on every console route whose
// handler declares no agent operation of its own and that is not person-only,
// so a new route is open to an Owner's or Admin's credential within its
// issuer's current rights without a line of its own. It runs last, directly
// around the handler.
func admitDefaultAgent(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if entry, ok := routeAuthorityFromContext(request.Context()); ok && entry.defaultAgent {
			agentOperation{entry.agentDefault, next.ServeHTTP}.ServeHTTP(writer, request)
			return
		}
		next.ServeHTTP(writer, request)
	})
}
