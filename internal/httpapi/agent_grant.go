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
	serveAgentOperation(w, r, op, "", nil)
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
	serveAgentOperation(w, r, op.agentOperation, op.grant, nil)
}

// All bearer alternatives share framing and one admission attempt. A refusal
// never retries the same presentation as another kind of credential.
func serveAgentOperation(w http.ResponseWriter, r *http.Request, op agentOperation, grant apitoken.Scope, read *readScopedOperation) {
	if !headerPresent(r, "Authorization") {
		op.handler(w, r)
		return
	}
	entry, registered := routeAuthorityFromContext(r.Context())
	if registered && (!entry.allowsAgent(op.capability, grant) || read != nil && !entry.allowsReadScope(read.scope, op.capability)) {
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
	// Middleware runs before chi has filled in the pattern.
	operation := r.Method + " " + chi.RouteContext(r.Context()).RoutePattern()
	if registered && entry.defaultAgent {
		operation = entry.key
	}
	session, actor, err := admitRouteBearer(withTrustedBearerSource(r.Context(), r.RemoteAddr), secret, operation, grant, read)
	if err != nil {
		writeAgentAdmissionFailure(w, err)
		return
	}
	if session.SelectedGrant != nil {
		serveSelectedUse(w, r, session, apitoken.SelectedAction(operation), op.handler, read)
		return
	}
	if read != nil && actor.Scope != apitoken.AgentOperations {
		admitted := r.Clone(r.Context())
		admitted.Header.Del("Authorization")
		read.serveScopedActor(w, admitted, actor)
		return
	}
	serveAgentUse(w, r, actor, op.capability, op.handler)
}

func admitRouteBearer(ctx context.Context, secret, operation string, grant apitoken.Scope, read *readScopedOperation) (auth.Session, apitoken.Actor, error) {
	service, _ := ctx.Value(agentAuthorityKey{}).(agentAuthority)
	legacy := apitoken.AgentOperations
	reads, _ := ctx.Value(readAuthorityKey{}).(readScopeAuthority)
	if read != nil && reads != nil {
		legacy = read.scope
	}
	if selected, ok := service.(selectedAuthority); ok && grant == "" && apitoken.SelectedAction(operation) != "" {
		return selected.AdmitOperation(ctx, secret, legacy, operation)
	}
	var actor apitoken.Actor
	var err error
	switch {
	case grant != "":
		granted, ok := service.(grantedAgentAuthority)
		if !ok {
			return auth.Session{}, actor, apitoken.ErrUnauthorized
		}
		actor, err = granted.AdmitGrantedAgent(ctx, secret, operation, grant)
	case read != nil && reads != nil:
		actor, err = reads.AdmitRead(ctx, secret, read.scope, operation)
	case service != nil:
		actor, err = service.AdmitAgent(ctx, secret, operation)
	default:
		err = apitoken.ErrUnauthorized
	}
	return auth.Session{}, actor, err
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
	if err != nil || actor.UseID == uuid.Nil || !canonicalid.Valid(actor.MintedByUserID) || actor.Scope != apitoken.AgentOperations {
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
	if _, ok := selectedSession(r.Context()); ok {
		return !headerPresent(r, name)
	}
	if _, ok := auth.AdmittedAgent(r.Context()); ok {
		return !headerPresent(r, name)
	}
	return exactSingletonHeader(r, name, expected)
}

// Both the single-grant handler and the dual-mode fleet reads advertise the
// capability their service checks inside its own snapshot.
type registeredAgentOperation interface{ agentCapability() authz.Capability }

func (op agentOperation) agentCapability() authz.Capability { return op.capability }
