package httpapi

import (
	"crypto/sha256"
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrorassignment"
)

func (routes ownerMirrorAssignmentRoutes) withdraw(writer http.ResponseWriter, request *http.Request) {
	if request.URL == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || !emptyBody(request) ||
		headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") ||
		!ownerTransportHeader(request, "Origin", routes.browser.expectedOrigin) ||
		!ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	endpoint, assignment := chi.URLParam(request, "deviceId"), chi.URLParam(request, "assignmentId")
	revisionText := chi.URLParam(request, "assignmentRevision")
	revision, err := strconv.ParseInt(revisionText, 10, 64)
	match, hasMatch := exactNonEmptyVisibleHeader(request, "If-Match")
	key, hasKey := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !canonicalid.Valid(endpoint) || !canonicalid.Valid(assignment) || err != nil || revision <= 0 || strconv.FormatInt(revision, 10) != revisionText ||
		!hasMatch || len(match) < 2 || match[0] != '"' || match[len(match)-1] != '"' || !hasKey || !validAgentIdempotencyKey(key) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.service.WithdrawMirrorAssignment(request.Context(), session, mirrorassignment.WithdrawalRequest{
		EndpointID: uuid.MustParse(endpoint),
		Expected: mirrorassignment.AssignmentIdentity{
			ID: uuid.MustParse(assignment), Revision: revision, Digest: match[1 : len(match)-1],
		},
		IdempotencyDigest: sha256.Sum256([]byte("brewmdm.mirror-assignment.withdraw.idempotency/v1\x00" + session.UserID + "\x00" + key)),
		Fingerprint: sha256.Sum256([]byte("brewmdm.mirror-assignment.withdraw.request/v1\x00" +
			request.Method + "\x00" + request.URL.EscapedPath() + "\x00" + match)),
	})
	if err != nil {
		writeMirrorWithdrawalFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes ownerMirrorAssignmentRoutes) readTarget(writer http.ResponseWriter, request *http.Request) {
	endpoint := chi.URLParam(request, "deviceId")
	if !canonicalid.Valid(endpoint) || !validOwnerOrAgentGET(request, routes.browser.expectedOrigin) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.service.ReadMirrorAssignmentTarget(request.Context(), session, endpoint)
	if err != nil {
		writeMirrorWithdrawalFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func writeMirrorWithdrawalFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, mirrorassignment.ErrInvalidInput):
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, mirrorassignment.ErrUnauthorized):
		writeFailure(writer, FailureSet{Authentication: err})
	case errors.Is(err, mirrorassignment.ErrTargetNotFound):
		writeNoStoreJSON(writer, http.StatusNotFound, map[string]string{"error": "active-endpoint-not-found"})
	case errors.Is(err, mirrorassignment.ErrAdmissionInFlight):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "mirror-admission-in-flight"})
	case errors.Is(err, mirrorassignment.ErrConflict):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "mirror-assignment-conflict"})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
