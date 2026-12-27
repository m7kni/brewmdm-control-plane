package httpapi

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
)

func fileVaultApprovalUUID(field json.RawMessage) (uuid.UUID, bool) {
	value, ok := decodeCanonicalUUID(field)
	if !ok {
		return uuid.Nil, false
	}
	id, err := canonicalid.Read(value)
	return id, err == nil
}

func fileVaultApprovalHandler(config MDMFileVaultRevealRoutesConfig, browser ownerEnrollmentRoutes, admit func(http.ResponseWriter, *http.Request, time.Time) (filevault.RevealCredentials, bool)) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		received := time.Now()
		id := chi.URLParam(request, "enrolmentId")
		if !canonicalid.Valid(id) || request.URL.RawQuery != "" || request.URL.ForceQuery || !fileVaultRevealTransport(request, config.ExpectedOrigin) ||
			headerPresent(request, "Authorization") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		enrolment, err := canonicalid.Read(id)
		if err != nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		fields, ok := browser.strictBody(writer, request, strictObject{fields: map[string]strictRule{
			"action": {kind: strictString}, "credentialId": {kind: strictString}, "reasonCode": {kind: strictString}, "reviewId": {kind: strictString},
		}, required: required("action")})
		if !ok {
			return
		}
		action, _ := decodeJSONString(fields["action"])
		switch action {
		case "review":
			credential, valid := fileVaultApprovalUUID(fields["credentialId"])
			reason, reasonOK := decodeJSONString(fields["reasonCode"])
			if len(fields) != 3 || !valid || !reasonOK || !filevault.ValidRevealReason(reason) {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
			credentials, ok := admit(writer, request, received)
			if !ok {
				return
			}
			result, publication, err := config.Service.ReviewAgentReveal(request.Context(), credentials, enrolment, credential, reason)
			writeFileVaultApprovalResult(writer, request, http.StatusOK, result, publication, err)
		case "approve":
			review, valid := fileVaultApprovalUUID(fields["reviewId"])
			if len(fields) != 2 || !valid {
				writeFailure(writer, FailureSet{Schema: errInvalidRequest})
				return
			}
			credentials, ok := admit(writer, request, received)
			if !ok {
				return
			}
			result, publication, err := config.Service.ApproveAgentReveal(request.Context(), credentials, enrolment, review)
			writeFileVaultApprovalResult(writer, request, http.StatusCreated, result, publication, err)
		default:
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		}
	}
}

func writeFileVaultApprovalResult(writer http.ResponseWriter, request *http.Request, status int, result any, publication filevault.Publication, err error) {
	if err != nil {
		writeFileVaultRevealFailure(writer, err)
		return
	}
	if !publication.Open(request.Context()) {
		writeFileVaultRevealFailure(writer, filevault.ErrRevealForbidden)
		return
	}
	writeNoStoreJSON(writer, status, result)
}
