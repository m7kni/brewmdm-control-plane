package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/clientaddr"
)

type apiTokenActorContextKey struct{}

// RequireAPIToken is the reusable scoped-owner-route boundary. Future fleet
// configuration handlers mount it around their concrete routes; this package
// deliberately grants no generic owner API access.
func RequireAPIToken(tokens *apitoken.Service, scope apitoken.Scope, next http.Handler) http.Handler {
	return requireAPIToken(tokens, scope, false, next)
}
func requireAPIToken(tokens *apitoken.Service, scope apitoken.Scope, fleetRead bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if tokens == nil || next == nil {
			writeFailure(writer, FailureSet{Dependency: apitoken.ErrUnavailable})
			return
		}
		presentation, ok := bearerPresentation(request)
		if !ok {
			writeFailure(writer, FailureSet{Authentication: apitoken.ErrUnauthorized})
			return
		}
		authorize := tokens.Authorize
		if fleetRead {
			authorize = tokens.AdmitFleetRead
		}
		actor, err := authorize(withTrustedBearerSource(request.Context(), request.RemoteAddr), presentation, scope)
		if err != nil {
			var limited *apitoken.RateLimitedError
			switch {
			case errors.As(err, &limited):
				writer.Header().Set("Retry-After", strconv.Itoa(limited.RetryAfter))
				writeFailure(writer, FailureSet{Budget: err})
			case errors.Is(err, apitoken.ErrBusy):
				writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "apply-conflict", "retryable": true})
			case errors.Is(err, apitoken.ErrForbidden):
				writeFailure(writer, FailureSet{Authorization: err})
			case errors.Is(err, apitoken.ErrUnauthorized):
				writeFailure(writer, FailureSet{Authentication: err})
			default:
				writeFailure(writer, FailureSet{Dependency: err})
			}
			return
		}
		serveAuthorizedAPIToken(writer, request, actor, scope, next)
	})
}

// serveAuthorizedAPIToken hands a request off after token admission. An
// Owner or Admin agent credential on a fleet configuration read receives the
// request stripped of proxy cookies.
func serveAuthorizedAPIToken(writer http.ResponseWriter, request *http.Request, actor apitoken.Actor, scope apitoken.Scope, next http.Handler) {
	if actor.Scope == apitoken.AgentOperations {
		admitted, ok := bearerWithoutBrowserState(request)
		if !ok {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		capability := authz.FleetConfigExport
		if scope == apitoken.FleetConfigPlan {
			capability = authz.FleetConfigPlan
		}
		serveAgentUse(writer, admitted, actor, capability, next)
		return
	}
	auth.MarkCallerChecked(request.Context(), auth.Session{UserID: actor.MintedByUserID})
	ctx := context.WithValue(request.Context(), apiTokenActorContextKey{}, actor)
	next.ServeHTTP(writer, request.WithContext(ctx))
}

// trustedBearerSource returns the peer only when it is a globally routable
// address, because that is the one case where it is the client. Behind a proxy
// that is the address a trusted one named (see clientaddr); no other forwarding
// header is ever read.
func trustedBearerSource(remoteAddr string) (netip.Addr, bool) {
	return clientaddr.Public(remoteAddr)
}

// withTrustedBearerSource is the one place a bearer-admitting route names the
// client for the per-source throttle. Every route that admits a bearer passes
// its context through here; without a trusted source only the shared window
// applies.
func withTrustedBearerSource(ctx context.Context, remoteAddr string) context.Context {
	if source, ok := trustedBearerSource(remoteAddr); ok {
		return apitoken.WithTrustedSource(ctx, source)
	}
	return ctx
}

func bearerPresentation(request *http.Request) (string, bool) {
	if request == nil {
		return "", false
	}
	values := request.Header.Values("Authorization")
	if len(values) != 1 || strings.Contains(values[0], ",") || !strings.HasPrefix(values[0], "Bearer ") {
		return "", false
	}
	presentation := strings.TrimPrefix(values[0], "Bearer ")
	return presentation, presentation != "" && !strings.ContainsAny(presentation, " \t\r\n")
}
