package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/auditstream"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// AuditStreamService is the continuous audit log destination. It is optional
// on AuditExportRoutesConfig: with no service the stream routes are not mounted.
type AuditStreamService interface {
	Get(context.Context) (auditstream.View, error)
	// Configure seals a secret, so it takes the whole session: the service
	// requires a fresh Owner proof for the router's authentication mode.
	Configure(context.Context, auth.Session, auditstream.Input) (auditstream.View, error)
	SetState(context.Context, string, auditstream.State) (auditstream.View, error)
	Delete(context.Context, string) error
}

const auditStreamPath = "/api/v1/audit-events/stream"

func mountAuditStreamRoutes(router interface {
	Method(string, string, http.Handler)
}, routes auditExportRoutes) {
	router.Method(http.MethodGet, auditStreamPath, agentOperation{authz.AuditExport, routes.streamGet})
	router.Method(http.MethodPut, auditStreamPath, http.HandlerFunc(routes.streamPut))
	router.Method(http.MethodDelete, auditStreamPath, http.HandlerFunc(routes.streamDelete))
	router.Method(http.MethodPost, auditStreamPath+"/pause", http.HandlerFunc(routes.streamPause))
	router.Method(http.MethodPost, auditStreamPath+"/resume", http.HandlerFunc(routes.streamResume))
}

func (routes auditExportRoutes) streamGet(writer http.ResponseWriter, request *http.Request) {
	if _, ok := routes.readSession(writer, request); !ok {
		return
	}
	view, err := routes.config.Stream.Get(request.Context())
	routes.streamResult(writer, http.StatusOK, view, err)
}

func (routes auditExportRoutes) streamPut(writer http.ResponseWriter, request *http.Request) {
	if !exactSingletonHeader(request, "Content-Type", "application/json") || !routes.streamTransport(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, 16<<10+1))
	if err != nil || len(raw) > 16<<10 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var input auditstream.Input
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.streamSession(writer, request)
	if !ok {
		return
	}
	view, err := routes.config.Stream.Configure(request.Context(), session, input)
	routes.streamResult(writer, http.StatusOK, view, err)
}

func (routes auditExportRoutes) streamDelete(writer http.ResponseWriter, request *http.Request) {
	if !routes.streamBodyless(writer, request) {
		return
	}
	session, ok := routes.streamSession(writer, request)
	if !ok {
		return
	}
	err := routes.config.Stream.Delete(request.Context(), session.UserID)
	if err != nil {
		routes.streamResult(writer, 0, auditstream.View{}, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func (routes auditExportRoutes) streamPause(writer http.ResponseWriter, request *http.Request) {
	routes.streamSetState(writer, request, auditstream.StatePaused)
}

func (routes auditExportRoutes) streamResume(writer http.ResponseWriter, request *http.Request) {
	routes.streamSetState(writer, request, auditstream.StateActive)
}

func (routes auditExportRoutes) streamSetState(writer http.ResponseWriter, request *http.Request, state auditstream.State) {
	if !routes.streamBodyless(writer, request) {
		return
	}
	session, ok := routes.streamSession(writer, request)
	if !ok {
		return
	}
	view, err := routes.config.Stream.SetState(request.Context(), session.UserID, state)
	routes.streamResult(writer, http.StatusOK, view, err)
}

func (routes auditExportRoutes) streamTransport(request *http.Request) bool {
	return ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) &&
		ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") &&
		ownerTransportHeader(request, "Sec-Fetch-Mode", "cors")
}

func (routes auditExportRoutes) streamBodyless(writer http.ResponseWriter, request *http.Request) bool {
	if request.URL.RawQuery != "" || request.URL.ForceQuery || !emptyBody(request) || (headerPresent(request, "Content-Type") && !exactSingletonHeader(request, "Content-Type", "application/json")) || headerPresent(request, "Content-Encoding") ||
		headerPresent(request, "Idempotency-Key") || !routes.streamTransport(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return false
	}
	return true
}

func (routes auditExportRoutes) streamSession(writer http.ResponseWriter, request *http.Request) (auth.Session, bool) {
	session, err := routes.config.Sessions.AuthorizeReportRequest(request, authz.AuditExport)
	if err != nil {
		writeSessionFailure(writer, err)
		return auth.Session{}, false
	}
	return session, true
}

func (routes auditExportRoutes) streamResult(writer http.ResponseWriter, status int, view auditstream.View, err error) {
	switch {
	case err == nil:
		writeNoStoreJSON(writer, status, view)
	case errors.Is(err, auditstream.ErrStepUpRequired):
		writeNoStoreJSON(writer, http.StatusForbidden, map[string]any{"error": "step-up-required", "cause": stepUpRequiredOIDCCause, "retryable": false, "requestId": ensureRequestID(writer)})
	case errors.Is(err, auth.ErrSessionUnavailable):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, auditstream.ErrInvalid):
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, auditstream.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: auditstream.ErrNotFound})
	default:
		writeFailure(writer, FailureSet{Dependency: auditstream.ErrUnavailable})
	}
}
