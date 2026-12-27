package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

const (
	mdmProfileDeliveryIssuesPath = "/api/v1/mdm/profiles/enrolments/{enrolmentId}/delivery-actions"
	mdmProfileDeliveryRetryPath  = mdmProfileDeliveryIssuesPath + "/{actionId}/retry"
)

type mdmProfileDeliveryService interface {
	DeliveryIssues(context.Context, auth.Session, string) ([]profiles.DeliveryIssue, error)
	RetryDelivery(context.Context, auth.Session, string, string, string) error
}

func (routes mdmProfileRoutes) deliveryIssues(w http.ResponseWriter, r *http.Request) {
	enrolment := chi.URLParam(r, "enrolmentId")
	if !routes.validRead(r) || r.URL.RawQuery != "" || !canonicalid.Valid(enrolment) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	service, ok := routes.config.Service.(mdmProfileDeliveryService)
	if !ok {
		writeFailure(w, FailureSet{Dependency: profiles.ErrInvalidDelivery})
		return
	}
	issues, err := service.DeliveryIssues(r.Context(), session, enrolment)
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string][]profiles.DeliveryIssue{"issues": issues})
}

var profileDeliveryRetrySchema = strictObject{fields: map[string]strictRule{
	"failedCommandUuid": {kind: strictString},
}, required: required("failedCommandUuid")}

func (routes mdmProfileRoutes) retryDelivery(w http.ResponseWriter, r *http.Request) {
	enrolment, action := chi.URLParam(r, "enrolmentId"), chi.URLParam(r, "actionId")
	if !routes.validMutation(r) || !canonicalid.Valid(enrolment) || !canonicalid.Valid(action) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	fields, ok := routes.browser.strictBody(w, r, profileDeliveryRetrySchema)
	if !ok {
		return
	}
	command, ok := decodeJSONString(fields["failedCommandUuid"])
	if !ok || !canonicalid.Valid(command) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	service, ok := routes.config.Service.(mdmProfileDeliveryService)
	if !ok {
		writeFailure(w, FailureSet{Dependency: profiles.ErrInvalidDelivery})
		return
	}
	if err := service.RetryDelivery(r.Context(), session, enrolment, action, command); err != nil {
		if errors.Is(err, profiles.ErrNotFound) {
			writeFailure(w, FailureSet{Resource: err})
			return
		}
		routes.writeFailure(w, err)
		return
	}
	writeNoStoreEmpty(w, http.StatusAccepted)
}
