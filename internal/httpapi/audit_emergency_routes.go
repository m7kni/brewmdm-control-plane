package httpapi

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

func (routes auditExportRoutes) openEmergencyAccess(writer http.ResponseWriter, request *http.Request) {
	if _, admitted := auth.AdmittedAgent(request.Context()); admitted {
		writeFailure(writer, FailureSet{Authorization: auth.ErrOwnerSessionForbidden})
		return
	}
	session, ok := routes.authorizeRead(writer, request, false, authz.AuditRead)
	if !ok {
		return
	}
	page, err := routes.config.Service.OpenEmergencyAccess(request.Context(), session)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		writeFailure(writer, FailureSet{Authentication: auth.ErrSessionUnavailable})
		return
	}
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: auditexport.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writeJSON(writer, http.StatusOK, page)
}

func (routes auditExportRoutes) acknowledgeEmergencyAccess(writer http.ResponseWriter, request *http.Request) {
	eventID := chi.URLParam(request, "eventID")
	if !canonicalid.Valid(eventID) || request.ContentLength != 0 || len(request.TransferEncoding) != 0 || !ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, admitted := auth.AdmittedAgent(request.Context()); admitted {
		writeFailure(writer, FailureSet{Authorization: auth.ErrOwnerSessionForbidden})
		return
	}
	session, ok := routes.authorizeRead(writer, request, false, authz.AuditRead)
	if !ok {
		return
	}
	err := routes.config.Service.AcknowledgeEmergencyAccess(request.Context(), session, eventID)
	if err != nil {
		writeEmergencyAuditFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func writeEmergencyAuditFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, auth.ErrOwnerSessionForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, auth.ErrOwnerSessionUnavailable), errors.Is(err, auth.ErrSessionUnavailable):
		writeFailure(writer, FailureSet{Authentication: auth.ErrSessionUnavailable})
	case errors.Is(err, auditexport.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, auditexport.ErrInvalidRequest):
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
	default:
		writeFailure(writer, FailureSet{Dependency: auditexport.ErrUnavailable})
	}
}
