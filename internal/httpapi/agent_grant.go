package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

type agentAuthorityKey struct{}

type agentAuthority interface {
	AdmitAgent(context.Context, string, string) (apitoken.Actor, error)
}

// agentOperation opts one registered handler into bearer authentication.
// Requests without a bearer follow the handler's original browser boundary.
type agentOperation struct {
	capability authz.Capability
	handler    http.HandlerFunc
}

func (op agentOperation) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	serveAgentOperation(w, r, op.capability, "", op.handler, func(ctx context.Context, service agentAuthority, secret, operation string) (apitoken.Actor, error) {
		return service.AdmitAgent(ctx, secret, operation)
	})
}

// grantedAgentOperation is agentOperation for a route an agent credential
// reaches only with an explicit capability on it. An authority that cannot
// check that capability admits nothing.
type grantedAgentOperation struct {
	agentOperation
	grant apitoken.Scope
}

type grantedAgentAuthority interface {
	AdmitGrantedAgent(ctx context.Context, presentation, operation string, grant apitoken.Scope) (apitoken.Actor, error)
}

func (op grantedAgentOperation) agentGrant() apitoken.Scope { return op.grant }

func deviceSecretsOperation(capability authz.Capability, handler http.HandlerFunc) grantedAgentOperation {
	return grantedAgentOperation{agentOperation{capability, handler}, apitoken.AgentDeviceSecrets}
}

func (op grantedAgentOperation) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	serveAgentOperation(w, r, op.capability, op.grant, op.handler, func(ctx context.Context, service agentAuthority, secret, operation string) (apitoken.Actor, error) {
		granted, ok := service.(grantedAgentAuthority)
		if !ok {
			return apitoken.Actor{}, apitoken.ErrUnauthorized
		}
		return granted.AdmitGrantedAgent(ctx, secret, operation, op.grant)
	})
}

func serveAgentOperation(w http.ResponseWriter, r *http.Request, capability authz.Capability, grant apitoken.Scope, handler http.HandlerFunc, admit func(context.Context, agentAuthority, string, string) (apitoken.Actor, error)) {
	if !headerPresent(r, "Authorization") {
		handler(w, r)
		return
	}
	if entry, ok := routeAuthorityFromContext(r.Context()); ok && !entry.allowsAgent(capability, grant) {
		writeFailure(w, FailureSet{Authorization: apitoken.ErrForbidden})
		return
	}
	r, ok := bearerWithoutBrowserState(r)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	secret, ok := bearerPresentation(r)
	if !ok {
		writeFailure(w, FailureSet{Authentication: apitoken.ErrUnauthorized})
		return
	}
	service, ok := r.Context().Value(agentAuthorityKey{}).(agentAuthority)
	if !ok {
		writeFailure(w, FailureSet{Authentication: apitoken.ErrUnauthorized})
		return
	}
	// Middleware runs before chi has filled in the pattern.
	operation := r.Method + " " + chi.RouteContext(r.Context()).RoutePattern()
	if entry, ok := routeAuthorityFromContext(r.Context()); ok && entry.defaultAgent {
		operation = entry.key
	}
	actor, err := admit(withTrustedBearerSource(r.Context(), r.RemoteAddr), service, secret, operation)
	if err != nil {
		writeAgentAdmissionFailure(w, err)
		return
	}
	serveAgentUse(w, r, actor, capability, handler)
}

func writeAgentAdmissionFailure(w http.ResponseWriter, err error) {
	var limited *apitoken.RateLimitedError
	switch {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.RetryAfter))
		writeFailure(w, FailureSet{Budget: err})
	case errors.Is(err, apitoken.ErrBusy):
		writeFailure(w, FailureSet{State: err})
	case errors.Is(err, apitoken.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, apitoken.ErrUnauthorized):
		writeFailure(w, FailureSet{Authentication: err})
	default:
		writeFailure(w, FailureSet{Dependency: err})
	}
}

func serveAgentUse(w http.ResponseWriter, r *http.Request, actor apitoken.Actor, capability authz.Capability, next http.Handler) {
	token, err := canonicalid.Read(actor.TokenID)
	if err != nil || actor.UseID == uuid.Nil || !canonicalUUID(actor.MintedByUserID) || actor.Scope != apitoken.AgentOperations {
		writeFailure(w, FailureSet{Dependency: apitoken.ErrUnavailable})
		return
	}
	session := auth.Session{UserID: actor.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: token, UseID: actor.UseID, Capability: capability}}
	auth.MarkCallerChecked(r.Context(), session)
	ctx := auth.WithAdmittedAgent(r.Context(), session)
	admitted := r.Clone(audit.WithAgentUse(ctx, actor.UseID))
	admitted.Header.Del("Authorization")
	next.ServeHTTP(w, admitted)
}

// validOwnerOrAgentGET checks an unparameterised read: the browser keeps its
// fetch metadata, while the bearer sends none.
func validOwnerOrAgentGET(request *http.Request, expectedOrigin string) bool {
	if request == nil || request.Method != http.MethodGet || request.URL == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || !emptyBody(request) ||
		!ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") ||
		headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		return false
	}
	origins := request.Header.Values("Origin")
	return len(origins) <= 1 && (len(origins) == 0 || origins[0] == expectedOrigin)
}

func ownerTransportHeader(r *http.Request, name, expected string) bool {
	if _, ok := auth.AdmittedAgent(r.Context()); ok {
		return !headerPresent(r, name)
	}
	return exactSingletonHeader(r, name, expected)
}

// Both the single-grant handler and the dual-mode fleet reads advertise the
// capability their service checks inside its own snapshot.
type registeredAgentOperation interface{ agentCapability() authz.Capability }

func (op agentOperation) agentCapability() authz.Capability { return op.capability }
