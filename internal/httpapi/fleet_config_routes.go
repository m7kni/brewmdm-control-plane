package httpapi

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

var fleetRouteBounds, fleetRouteBoundsErr = adminapi.FleetConfigLimitsV1()

// These are concrete production authorities, not a generic callback that can
// accidentally bypass the same-snapshot validator/planner or token-use audit.
type FleetConfigRoutesConfig struct {
	Tokens         *apitoken.Service
	Sessions       OwnerEnrollmentSessions
	Service        *fleetconfig.Service
	ExpectedOrigin string
	gitTransport   http.RoundTripper
}

// UseGitTransport replaces how the plan routes reach the repository host.
func (config *FleetConfigRoutesConfig) UseGitTransport(transport http.RoundTripper) {
	config.gitTransport = transport
}

func MountFleetConfigRoutes(router chi.Router, config FleetConfigRoutesConfig) error {
	if fleetRouteBoundsErr != nil || router == nil || config.Tokens == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("fleet configuration routes require token, browser and snapshot authorities")
	}
	routes := fleetConfigRoutes{config: config, budget: &fleetBrowserBudget{windows: map[string]fleetBrowserWindow{}}, webhookRate: newPublicRate(gitWebhookRatePerAddress, gitWebhookRateShared)}
	router.Method(http.MethodPost, "/api/v1/fleet-config/export", fleetConfigReadOperation{routes.handler(false), authz.FleetConfigExport})
	planRoutes := routes
	planRoutes.budget = &fleetBrowserBudget{windows: map[string]fleetBrowserWindow{}}
	router.Method(http.MethodPost, "/api/v1/fleet-config/plan", fleetConfigReadOperation{planRoutes.handler(true), authz.FleetConfigPlan})
	router.Method(http.MethodGet, gitRefreshPath, agentOperation{authz.FleetConfigPlan, routes.readGitRefresh})
	for _, route := range gitProposalRoutes {
		handler := agentOperation{authz.FleetConfigApply, func(w http.ResponseWriter, r *http.Request) { routes.gitProposal(w, r, route) }}
		router.Method(http.MethodGet, route.path, handler)
		router.Method(http.MethodPost, route.path, handler)
	}
	router.Post(gitWebhookDeliveryPath, routes.receiveGitWebhook)
	return nil
}

type fleetConfigRoutes struct {
	config FleetConfigRoutesConfig
	budget *fleetBrowserBudget
	// webhookRate bounds unsigned callers of the Git webhook.
	webhookRate publicRate
}

func (routes fleetConfigRoutes) handler(plan bool) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Cache-Control", "no-store")
		bearer := headerPresent(request, "Authorization")
		browser := false
		for _, cookie := range request.Cookies() {
			if cookie.Name == "__Host-brewmdm-session" || cookie.Name == "__Host-brewmdm-csrf" {
				browser = true
			}
		}
		if bearer && browser {
			writeNoStoreJSON(writer, 400, map[string]string{"error": "ambiguous-authentication"})
			return
		}
		if request.URL.RawQuery != "" || !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Idempotency-Key") || nonEmptyFleetEncoding(request) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		if request.Body == nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		// The body is read only after the caller is authenticated and inside its
		// rate budget: an unauthenticated peer must not make the server buffer and
		// strict-decode up to the transport limit.
		var gitSource *fleetconfig.GitSource
		gitPlan := false
		var adopt []string
		var comparison *fleetconfig.ExportComparisonRequest
		readBody := func(w http.ResponseWriter, r *http.Request) (fleetconfig.ExportRequest, fleetconfig.PlanRequest, bool) {
			var export fleetconfig.ExportRequest
			var input fleetconfig.PlanRequest
			limit := int64(fleetRouteBounds.RootBytes) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
			if plan {
				limit = int64(fleetRouteBounds.TransportBytes) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
			}
			raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
			if err != nil {
				writeFailure(w, FailureSet{Schema: errInvalidRequest})
				return export, input, false
			}
			if plan {
				if pair, ok := fleetconfig.DecodeExportComparison(raw); ok {
					comparison = &pair
				} else if source, ok := fleetconfig.DecodeGitSource(raw); ok {
					gitSource = &source
				} else if keys, ok := fleetconfig.DecodeGitPlanRequest(raw); ok {
					gitPlan, adopt = true, keys
				} else {
					input, err = fleetconfig.DecodePlanRequest(raw)
				}
			} else {
				export, err = fleetconfig.DecodeExportRequest(raw)
			}
			if err != nil {
				writeFleetConfigFailure(w, err)
				return export, input, false
			}
			return export, input, true
		}
		planResponse := func(r *http.Request, session *auth.Session, input fleetconfig.PlanRequest) (any, error) {
			if comparison != nil {
				return routes.config.Service.CompareExports(*comparison)
			}
			if gitPlan {
				ctx := r.Context()
				if token, ok := ctx.Value(apiTokenActorContextKey{}).(apitoken.Actor); ok {
					if issuer, err := canonicalid.Read(token.MintedByUserID); err == nil {
						ctx = fleetconfig.WithPlanIssuer(ctx, issuer)
					}
				}
				return routes.config.Service.PlanGitConnection(ctx, session, routes.config.gitTransport, adopt)
			}
			if gitSource != nil {
				if gitSource.Layout != "" {
					return routes.config.Service.ComparePortableGit(r.Context(), session, *gitSource, routes.config.gitTransport)
				}
				return routes.config.Service.CompareGit(r.Context(), session, *gitSource, routes.config.gitTransport)
			}
			if session != nil {
				return routes.config.Service.PlanBrowser(r.Context(), *session, input)
			}
			return routes.config.Service.Plan(r.Context(), input)
		}
		scope := apitoken.FleetConfigExport
		if plan {
			scope = apitoken.FleetConfigPlan
		}
		if bearer {
			requireAPIToken(routes.config.Tokens, scope, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				export, input, ok := readBody(w, r)
				if !ok {
					return
				}
				if plan {
					value, e := planResponse(r, nil, input)
					if e != nil {
						writeFleetConfigFailure(w, e)
						return
					}
					writeNoStoreJSON(w, 200, value)
				} else {
					value, e := routes.config.Service.Export(r.Context(), export)
					if e != nil {
						writeFleetConfigFailure(w, e)
						return
					}
					writeNoStoreJSON(w, 200, value)
				}
			})).ServeHTTP(writer, request)
			return
		}
		if !browser {
			writeFailure(writer, FailureSet{Authentication: auth.ErrSessionUnavailable})
			return
		}
		browserRoutes := ownerEnrollmentRoutes{sessions: routes.config.Sessions, expectedOrigin: routes.config.ExpectedOrigin}
		if !browserRoutes.validSchemaRequest(request) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		token, csrf, ok := ownerEnrollmentCredentials(request)
		if !ok {
			writeFailure(writer, FailureSet{Authentication: auth.ErrSessionUnavailable})
			return
		}
		session, err := routes.config.Sessions.AuthorizeSession(request.Context(), token, csrf, auth.GeneralSession)
		if auth.SessionOutage(err) {
			writeSessionFailure(writer, err)
			return
		}
		if err != nil {
			writeFailure(writer, FailureSet{Authentication: auth.ErrSessionUnavailable})
			return
		}
		if session.Scope != auth.GeneralSession {
			writeFailure(writer, FailureSet{Authorization: auth.ErrSessionUnavailable})
			return
		}
		if !canonicalid.Valid(session.ID) || !canonicalid.Valid(session.UserID) {
			writeFailure(writer, FailureSet{Authentication: auth.ErrSessionUnavailable})
			return
		}
		capability := authz.FleetConfigExport
		if plan {
			capability = authz.FleetConfigPlan
		}
		if err = routes.config.Service.AuthorizeBrowser(request.Context(), session, capability); err != nil {
			writeFleetConfigFailure(writer, err)
			return
		}
		retry, available := routes.budget.admit(session.ID, time.Now())
		if !available {
			writeFailure(writer, FailureSet{Dependency: fleetconfig.Error{Code: "unavailable"}})
			return
		}
		if retry > 0 {
			writer.Header().Set("Retry-After", strconv.Itoa(retry))
			writeFailure(writer, FailureSet{Budget: errInvalidRequest})
			return
		}
		export, input, ok := readBody(writer, request)
		if !ok {
			return
		}
		if plan {
			value, e := planResponse(request, &session, input)
			if e != nil {
				writeFleetConfigFailure(writer, e)
				return
			}
			writeNoStoreJSON(writer, 200, value)
		} else {
			value, e := routes.config.Service.ExportBrowser(request.Context(), session, export)
			if e != nil {
				writeFleetConfigFailure(writer, e)
				return
			}
			writeNoStoreJSON(writer, 200, value)
		}
	}
}
func nonEmptyFleetEncoding(request *http.Request) bool {
	values := request.Header.Values("Content-Encoding")
	return len(values) > 1 || len(values) == 1 && values[0] != ""
}
func writeFleetConfigFailure(writer http.ResponseWriter, err error) {
	var ownerRequired fleetconfig.OwnerRequired
	if errors.As(err, &ownerRequired) {
		writeNoStoreJSON(writer, http.StatusForbidden, map[string]any{"error": "owner-required", "cause": ownerRequired.Error(), "retryable": false})
		return
	}
	if errors.Is(err, fleetconfig.ErrForbidden) {
		writeFailure(writer, FailureSet{Authorization: err})
		return
	}
	var scopeMismatch fleetconfig.ExportScopeMismatch
	if errors.As(err, &scopeMismatch) {
		writeNoStoreJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid-request", "cause": scopeMismatch.Error(), "retryable": false})
		return
	}
	var gitRefusal fleetconfig.GitReferenceRefusal
	if errors.As(err, &gitRefusal) {
		body := map[string]any{"error": "unrepresentable-resource", "cause": gitRefusal.Error(), "retryable": false}
		if groups := gitRefusal.Adoptable(); len(groups) > 0 {
			body["adoptable"] = groups
		}
		writeNoStoreJSON(writer, http.StatusUnprocessableEntity, body)
		return
	}
	var representation fleetconfig.RepresentationRefusal
	if errors.As(err, &representation) {
		writeNoStoreJSON(writer, http.StatusUnprocessableEntity, map[string]any{"error": "unrepresentable-resource", "cause": representation.Error(), "retryable": false})
		return
	}
	var failure fleetconfig.Error
	if !errors.As(err, &failure) {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	status := 503
	retryable := true
	switch failure.Code {
	case "invalid-request":
		status = 400
		retryable = false
	case "not-found":
		status = 404
		retryable = false
	case "instance-mismatch", "identity-kind-conflict":
		status = 409
		retryable = false
	case "export-round-trip-conflict":
		status = 409
	case "unrepresentable-resource":
		status = 422
		retryable = false
	default:
		failure.Code = "unavailable"
	}
	writeNoStoreJSON(writer, status, map[string]any{"error": failure.Code, "retryable": retryable})
}

type fleetBrowserWindow struct {
	start    time.Time
	requests int
}
type fleetBrowserBudget struct {
	mu      sync.Mutex
	windows map[string]fleetBrowserWindow
}

func (b *fleetBrowserBudget) admit(sessionID string, now time.Time) (int, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if fleetRouteBoundsErr != nil {
		return 0, false
	}
	windowDuration := time.Duration(fleetRouteBounds.BrowserWindowSeconds) * time.Second // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	// Expired sessions need no timer or goroutine. Bound memory even when many
	// authenticated sessions arrive during a window; fail closed when saturated.
	for key, window := range b.windows {
		if !now.Before(window.start.Add(windowDuration)) {
			delete(b.windows, key)
		}
	}
	window, ok := b.windows[sessionID]
	if !ok {
		if uint64(len(b.windows)) >= fleetRouteBounds.BrowserMaximumSessions {
			return 0, false
		}
		window = fleetBrowserWindow{start: now}
	}
	if uint64(window.requests) >= fleetRouteBounds.BrowserRequestsPerWindow { // #nosec G115 -- lengths and counts are non-negative.
		return int(window.start.Add(windowDuration).Sub(now)/time.Second) + 1, true
	}
	window.requests++
	b.windows[sessionID] = window
	return 0, true
}

type fleetConfigReadOperation struct {
	http.HandlerFunc
	capability authz.Capability
}

func (op fleetConfigReadOperation) agentCapability() authz.Capability { return op.capability }
