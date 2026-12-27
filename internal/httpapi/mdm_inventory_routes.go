package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
)

type MDMInventoryService interface {
	Enqueue(context.Context, auth.Session, string, string) (inventory.Delivery, error)
}
type MDMInventoryRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        MDMInventoryService
	ExpectedOrigin string
}

func MountMDMInventoryRoutes(router chi.Router, config MDMInventoryRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("MDM inventory routes require browser dependencies")
	}
	routes := mdmInventoryRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodPost, "/api/v1/mdm/inventory-queries", agentOperation{authz.OperationsCreate, routes.enqueue})
	return nil
}

type mdmInventoryRoutes struct {
	config  MDMInventoryRoutesConfig
	browser ownerEnrollmentRoutes
}

var mdmInventoryQuerySchema = strictObject{fields: map[string]strictRule{"enrolmentId": {kind: strictString}, "requestType": {kind: strictString}}, required: required("enrolmentId", "requestType")}

func (routes mdmInventoryRoutes) enqueue(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmInventoryQuerySchema)
	if !ok {
		return
	}
	enrolment, one := decodeJSONString(fields["enrolmentId"])
	query, two := decodeJSONString(fields["requestType"])
	if !one || !two || !canonicalid.Valid(enrolment) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	delivery, err := routes.config.Service.Enqueue(request.Context(), session, enrolment, query)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusAccepted, delivery)
}
func (routes mdmInventoryRoutes) validMutation(request *http.Request) bool {
	return request != nil && request.URL.RawQuery == "" && exactSingletonHeader(request, "Content-Type", "application/json") && ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) && ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(request, "Sec-Fetch-Mode", "cors")
}
func (routes mdmInventoryRoutes) failure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, inventory.ErrInvalidRequest):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, inventory.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, inventory.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
