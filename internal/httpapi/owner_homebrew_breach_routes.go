package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

type OwnerHomebrewBreach interface {
	ReviewBreach(context.Context, auth.Session, string, *groups.Service) (compliance.BreachReview, error)
	ClearBreach(context.Context, auth.Session, string, string, string) error
}

func (routes ownerWaveTwoRoutes) mountHomebrewBreach(router chi.Router) {
	router.Get(string(obs.RouteOwnerHomebrewBreach), routes.reviewHomebrewBreach)
	router.Post(string(obs.RouteOwnerHomebrewBreachClearance), routes.clearHomebrewBreach)
}

func (routes ownerWaveTwoRoutes) reviewHomebrewBreach(writer http.ResponseWriter, request *http.Request) {
	device := chi.URLParam(request, "deviceId")
	if !canonicalid.Valid(device) || request.URL.RawQuery != "" || !emptyBody(request) || headerPresent(request, "Authorization") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeListGET(writer, request)
	if !ok {
		return
	}
	service, ok := routes.config.Compliance.(OwnerHomebrewBreach)
	if !ok {
		writeFailure(writer, FailureSet{Dependency: compliance.ErrUnavailable})
		return
	}
	review, err := service.ReviewBreach(request.Context(), session, device, routes.config.BreachGroups)
	if err != nil {
		writeHomebrewBreachFailure(writer, err)
		return
	}
	routes.writeBoundedJSON(writer, review)
}

var homebrewBreachClearanceBody = strictObject{
	fields:   map[string]strictRule{"executionId": {kind: strictString}, "reason": {kind: strictString}},
	required: required("executionId", "reason"),
}

func (routes ownerWaveTwoRoutes) clearHomebrewBreach(writer http.ResponseWriter, request *http.Request) {
	device := chi.URLParam(request, "deviceId")
	if !canonicalid.Valid(device) || request.URL.RawQuery != "" || !routes.browser.validSchemaRequest(request) ||
		headerPresent(request, "Content-Encoding") || headerPresent(request, "Authorization") || headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, homebrewBreachClearanceBody)
	if !ok {
		return
	}
	var execution, reason string
	if json.Unmarshal(fields["executionId"], &execution) != nil || json.Unmarshal(fields["reason"], &reason) != nil ||
		!canonicalid.Valid(execution) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	service, ok := routes.config.Compliance.(OwnerHomebrewBreach)
	if !ok {
		writeFailure(writer, FailureSet{Dependency: compliance.ErrUnavailable})
		return
	}
	if err := service.ClearBreach(request.Context(), session, device, execution, reason); err != nil {
		writeHomebrewBreachFailure(writer, err)
		return
	}
	routes.writeBoundedJSON(writer, map[string]string{"executionId": execution})
}

func writeHomebrewBreachFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, compliance.ErrInvalidInput):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, compliance.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, compliance.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, compliance.ErrConflict):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
