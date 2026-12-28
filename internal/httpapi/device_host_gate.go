package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/accountdriven"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
)

// deviceHostRoutes is the unconditional part of the device origin allowlist:
// the Apple MDM device protocol. Asset delivery, legacy discovery, health,
// owner, console, setup and development-authentication routes stay off it.
var deviceHostRoutes = map[string]bool{
	http.MethodGet + " " + enrol.ADEWebPath:             true,
	http.MethodGet + " " + oidc.ADECallbackPath:         true,
	http.MethodPut + " /mdm/v1/checkin":                 true,
	http.MethodPut + " /mdm/v1/connect":                 true,
	http.MethodGet + " /mdm/v1/service-ca/scep":         true,
	http.MethodPost + " /mdm/v1/service-ca/scep":        true,
	http.MethodGet + " /mdm/v1/scep":                    true,
	http.MethodPost + " /mdm/v1/scep":                   true,
	http.MethodPost + " /mdm/v1/ade/enroll":             true,
	http.MethodPost + " /mdm/v1/watch/enrol":            true,
	http.MethodGet + " " + oidc.PlatformSSOCallbackPath: true,
	// The management app's ServerURL is the device origin (#4394).
	http.MethodPost + " " + appSessionPath:     true,
	http.MethodGet + " " + appOrganisationPath: true,
	http.MethodGet + " " + appDevicePath:       true,
	http.MethodGet + " " + appNoticesPath:      true,
}

// deviceHostAgentRoutes is a closed list of method and router pattern pairs.
// A new agent handler does not become reachable on the device origin by prefix.
// These routes keep their own device, proof or capability checks. The claims
// handler additionally refuses interactive initiation on the device origin.
var deviceHostAgentRoutes = map[string]bool{
	"POST /agent/v1/authentication/challenges":                 true,
	"POST /agent/v1/authentication/session":                    true,
	"POST /agent/v1/brew-configuration/acknowledgements":       true,
	"GET /agent/v1/brew-configuration/effective":               true,
	"POST /agent/v1/brew-configuration/effective":              true,
	"GET /agent/v1/app-reporting/scope":                        true,
	"POST /agent/v1/app-reporting/pending-app":                 true,
	"POST /agent/v1/app-reporting/patcher-progress":            true,
	"GET /agent/v1/app-reporting/definition-files/scope":       true,
	"POST /agent/v1/app-reporting/definition-files":            true,
	"POST /agent/v1/catalogue/managed-items/query":             true,
	"POST /agent/v1/catalogue/managed-items/requests":          true,
	"POST /agent/v1/catalogue/query":                           true,
	"POST /agent/v1/catalogue/requests":                        true,
	"POST /agent/v1/catalogue/self-installs":                   true,
	"POST /agent/v1/command-analytics":                         true,
	"POST /agent/v1/command-analytics/user-origin":             true,
	"PUT /agent/v1/command-analytics/user-origin/status":       true,
	"POST /agent/v1/device-facts":                              true,
	"POST /agent/v1/device-key-rotation/challenges":            true,
	"POST /agent/v1/device-key-rotation/complete":              true,
	"GET /agent/v1/diagnostics/configuration":                  true,
	"POST /agent/v1/endpoint-log-stream/batches":               true,
	"GET /agent/v1/endpoint-log-stream/configuration":          true,
	"POST /agent/v1/endpoint-update/outcomes":                  true,
	"GET /agent/v1/endpoint-update/packages/{manifestId}":      true,
	"POST /agent/v1/endpoint-update/refusals":                  true,
	"GET /agent/v1/endpoint-update/resolve":                    true,
	"POST /agent/v1/endpoint-update/stages":                    true,
	"POST /agent/v1/enrollment/challenges":                     true,
	"POST /agent/v1/enrollment/claims":                         true,
	"POST /agent/v1/enrollment/complete":                       true,
	"POST /agent/v1/homebrew-mirror-artefact-admission-grants": true,
	"POST /agent/v1/homebrew-mirror-artefact-admissions":       true,
	"POST /agent/v1/homebrew-mirror-artefact-offers":           true,
	"GET /agent/v1/homebrew-mirror-assignment/effective":       true,
	"POST /agent/v1/homebrew-mirror-assignment/effective":      true,
	"POST /agent/v1/homebrew-mirror-assignment/receipts":       true,
	"POST /agent/v1/inventory/homebrew/snapshots":              true,
	"GET " + agentPendingNativeUpdatesPath:                     true,
	"POST " + agentNoticesQueryPath:                            true,
	"POST " + agentNoticesReceiptsPath:                         true,
	"POST /agent/v1/operations/poll":                           true,
	"GET /agent/v1/operations/stream":                          true,
	"POST /agent/v1/operations/{operationId}/acknowledgements": true,
	"POST /agent/v1/operations/{operationId}/failures":         true,
	"POST /agent/v1/operations/{operationId}/output-chunks":    true,
	"POST /agent/v1/operations/{operationId}/results":          true,
	"POST /agent/v1/operations/{operationId}/starts":           true,
	"POST /agent/v1/policy/application-acknowledgements":       true,
	"GET /agent/v1/policy/effective":                           true,
	"POST /agent/v1/policy/homebrew/containment-reports":       true,
	"POST /agent/v1/scripts/results":                           true,
	"GET " + agentPolicyRootPath:                               true,
	"GET " + agentScriptWorkPath:                               true,
	"POST " + agentScriptWorkRunsPath:                          true,
	"PUT " + agentScriptWorkStatusPath:                         true,
	"PUT " + agentUbuntuUpdatesStatusPath:                      true,
	"GET " + agentUbuntuUpdatesWorkPath:                        true,
	"POST " + agentUbuntuUpdatesResultsPath:                    true,
	"POST /agent/v1/policy/trust-bootstrap":                    true,
	"POST /agent/v1/runtime-surface-status":                    true,
	"GET " + agentSetupProgressPath:                            true,
	"POST " + tapTrustReportPath:                               true,
	"POST /agent/v1/upgrade-safety/status":                     true,
	"POST /agent/v1/version-lock/application-receipts":         true,
	"GET /api/v1/agent/commands":                               true,
	"POST /api/v1/agent/commands":                              true,
	"GET /api/v1/agent/custom-attributes":                      true,
	"POST /api/v1/agent/custom-attributes":                     true,
	"POST /api/v1/agent/dependency-edges":                      true,
	"GET /api/v1/agent/endpoint-secrets":                       true,
	"POST /api/v1/agent/endpoint-secrets":                      true,
	"POST /api/v1/agent/install-candidate-licence-evidence":    true,
}

type deviceHostAgentRequestKey struct{}

const (
	deviceHostRefusedRoute   = "/device-host-refused"
	deviceHostManifestPrefix = "/mdm/v1/applications/"
	deviceHostManifestSuffix = "/manifest"
)

type deviceHostGate struct {
	base     http.Handler
	routes   chi.Routes
	hostname string
	agents   bool
	refused  http.Handler
}

// DeviceHostGateObservability supplies the server boundary for refusals that
// never enter the application router. It does not alter allowed requests.
type DeviceHostGateObservability struct {
	Logger  *slog.Logger
	Observe interface {
		RequestCompleted(context.Context, obs.RequestEvent)
	}
}

// ComposeDeviceHostGate restricts requests whose Host is the device origin's
// hostname to the device route allowlist. Every other request on that host is
// answered 404 with no-store before it reaches the router, so no SPA fallback,
// owner, console or development-authentication handler is reachable there.
// Requests for any other host pass through unchanged. An empty device origin
// returns base itself. The agent allowlist applies only if boundAgentOrigin
// exactly equals the configured device origin.
func ComposeDeviceHostGate(base http.Handler, deviceOrigin, boundAgentOrigin string, observation ...DeviceHostGateObservability) (http.Handler, error) {
	if deviceOrigin == "" {
		return base, nil
	}
	if base == nil {
		return nil, errors.New("base handler is required")
	}
	routes, ok := base.(chi.Routes)
	if !ok {
		return nil, errors.New("device host gate requires a chi router")
	}
	parsed, err := url.Parse(deviceOrigin)
	if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" || parsed.User != nil || parsed.Hostname() == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return nil, errors.New("device origin is invalid")
	}
	// The device origin is an ASCII DNS name (letters, digits, dots and
	// hyphens): no IP literal, bracket, zone id, escape or Unicode hostname
	// that a client would send in another spelling.
	if hostname := parsed.Hostname(); net.ParseIP(hostname) != nil || !deviceHostnameIsLDH(strings.ToLower(hostname)) || strings.ContainsAny(deviceOrigin, "[]%") {
		return nil, errors.New("device origin must name a DNS host")
	}
	// Refusals bypass routing, not the router's access-log and telemetry
	// boundaries. Use a closed synthetic route, never the untrusted URL.
	middlewares := routes.Middlewares()
	if len(observation) > 0 {
		middlewares = chi.Middlewares{RequestLoggingMiddleware(observation[0].Logger)}
		if observation[0].Observe != nil {
			vocabulary := obs.NewRouteVocabulary([]string{deviceHostRefusedRoute})
			middlewares = append(middlewares, observabilityMiddleware(observation[0].Observe, &vocabulary))
		}
	}
	refused := middlewares.Handler(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if attribution, ok := request.Context().Value(requestLogAttributionKey{}).(*requestLogAttribution); ok && attribution != nil {
			attribution.setFailure(failureSurfaceDeviceHostGate, failureStepDeviceHostRouting, failureCauseDeviceHostRefuse)
		}
		writer.Header().Set("Cache-Control", "no-store")
		http.Error(writer, http.StatusText(http.StatusNotFound), http.StatusNotFound)
	}))
	return deviceHostGate{base: base, routes: routes, hostname: strings.ToLower(parsed.Hostname()), agents: deviceOrigin == boundAgentOrigin, refused: refused}, nil
}

func (gate deviceHostGate) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if !gate.deviceHost(request.Host) {
		gate.base.ServeHTTP(writer, request)
		return
	}
	if request.URL != nil && request.URL.RawPath == "" {
		match := chi.NewRouteContext()
		pattern := gate.routes.Find(match, request.Method, request.URL.Path)
		if pattern != "" && deviceHostRouteAllowed(request) {
			gate.base.ServeHTTP(writer, request)
			return
		}
		if gate.agents && deviceHostAgentRoutes[request.Method+" "+pattern] && deviceAgentParamsAllowed(pattern, match) {
			ctx := context.WithValue(request.Context(), deviceHostAgentRequestKey{}, true)
			gate.base.ServeHTTP(writer, request.WithContext(ctx))
			return
		}
	}
	routeContext := chi.NewRouteContext()
	routeContext.RoutePatterns = []string{deviceHostRefusedRoute}
	gate.refused.ServeHTTP(writer, request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext)))
}

func deviceAgentParamsAllowed(pattern string, match *chi.Context) bool {
	// The agent allowlist has only single-segment UUID parameters. Check the
	// router's matched value, not a wildcard or a normalised path.
	_, param, hasParam := strings.Cut(pattern, "{")
	if !hasParam {
		return true
	}
	name, _, ok := strings.Cut(param, "}")
	return ok && canonicalid.Valid(match.URLParam(name))
}

// deviceHost is fail-closed by construction (D-L200-42): it does not parse
// Host spellings. The percent-decoded, lower-cased Host is the device host
// when it contains the device hostname anywhere, so ports, brackets, dots,
// encodings and subdomain or suffix spellings are all gated. A Host that
// fails to percent-decode is also treated as the device host. Config refuses
// a device hostname that overlaps the public or asset hostname, so those
// hosts never match.
func (gate deviceHostGate) deviceHost(host string) bool {
	decoded, err := url.PathUnescape(host)
	if err != nil {
		return true
	}
	return strings.Contains(strings.ToLower(decoded), gate.hostname)
}

// deviceHostnameIsLDH reports whether hostname is a non-empty ASCII DNS name
// made only of lower-case letters, digits, dots and hyphens.
func deviceHostnameIsLDH(hostname string) bool {
	if hostname == "" {
		return false
	}
	for index := 0; index < len(hostname); index++ {
		character := hostname[index]
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '.' && character != '-' {
			return false
		}
	}
	return true
}

func deviceHostRouteAllowed(request *http.Request) bool {
	if request.URL == nil || request.URL.RawPath != "" {
		return false
	}
	path := request.URL.Path
	rest, acme := strings.CutPrefix(path, "/mdm/v1/acme/")
	if !acme {
		rest, acme = strings.CutPrefix(path, enrol.ServiceACMEPath)
	}
	if acme {
		if request.URL.RawQuery != "" || request.URL.ForceQuery {
			return false
		}
		switch request.Method {
		case http.MethodHead:
			return rest == "new-nonce"
		case http.MethodGet:
			return rest == "directory" || rest == "new-nonce"
		case http.MethodPost:
			if rest == "new-account" || rest == "new-order" {
				return true
			}
			kind, value, _ := strings.Cut(rest, "/")
			switch kind {
			case "account":
				value = strings.TrimSuffix(value, "/orders")
			case "order":
				value = strings.TrimSuffix(value, "/finalize")
			case "authz", "chall", "cert":
			default:
				return false
			}
			return canonicalid.Valid(value)
		default:
			return false
		}
	}
	if request.Method == http.MethodGet && (path == accountdriven.DiscoveryPath || path == accountdriven.EmployeeCallbackPath || accountdriven.IsAuthenticationPath(path)) {
		return true
	}
	// The app's read receipt names one notice by canonical id, with no query.
	if rest, ok := strings.CutPrefix(path, appNoticesPath+"/"); ok && request.Method == http.MethodPost {
		id, found := strings.CutSuffix(rest, "/read")
		return found && canonicalid.Valid(id) && request.URL.RawQuery == "" && !request.URL.ForceQuery
	}
	if request.Method == http.MethodPost && path == accountdriven.EnrollmentPath {
		return request.URL.RawQuery == "" && !request.URL.ForceQuery
	}
	if deviceHostRoutes[request.Method+" "+path] {
		return true
	}
	if request.Method == http.MethodGet && enrol.IsPlatformSSOStartPath(path) {
		return request.URL.RawQuery == "" && !request.URL.ForceQuery
	}
	// The built-in service CA's distribution points (#2948): one issuing CA's
	// CRL or certificate, by canonical id, with no query.
	if request.Method == http.MethodGet && serviceCAPublicPath(path) {
		return request.URL.RawQuery == "" && !request.URL.ForceQuery
	}
	if request.Method != http.MethodGet || !strings.HasPrefix(path, deviceHostManifestPrefix) || !strings.HasSuffix(path, deviceHostManifestSuffix) {
		return false
	}
	id := strings.TrimSuffix(strings.TrimPrefix(path, deviceHostManifestPrefix), deviceHostManifestSuffix)
	if len(id) != 32 || len(path) != len(deviceHostManifestPrefix)+32+len(deviceHostManifestSuffix) {
		return false
	}
	for index := 0; index < len(id); index++ {
		if (id[index] < '0' || id[index] > '9') && (id[index] < 'a' || id[index] > 'f') {
			return false
		}
	}
	return true
}
