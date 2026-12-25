package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// MDMSelfServiceService is the Owner half of managed-package self-service
// (#1573): offers of a catalogue item to a device group, and the decisions on
// requests from Macs.
type MDMSelfServiceService interface {
	ReadSelfServiceOffers(context.Context, auth.Session, uuid.UUID, uuid.UUID) (pkgcatalogue.Offers, error)
	SetSelfServiceOffer(context.Context, auth.Session, uuid.UUID, pkgcatalogue.OfferInput) (pkgcatalogue.Offer, bool, error)
	WithdrawSelfServiceOffer(context.Context, auth.Session, uuid.UUID, uuid.UUID) (pkgcatalogue.Offer, error)
	ReadSelfServiceRequests(context.Context, auth.Session, pkgcatalogue.SelfServiceRequestScope, string) (pkgcatalogue.SelfServiceRequests, error)
	ReadStoreRequests(context.Context, auth.Session, pkgcatalogue.SelfServiceRequestScope, string) (pkgcatalogue.StoreSelfServiceRequests, error)
	ApproveSelfServiceRequest(context.Context, auth.Session, uuid.UUID) (pkgcatalogue.SelfServiceRequest, error)
	RejectSelfServiceRequest(context.Context, auth.Session, uuid.UUID, string) (pkgcatalogue.SelfServiceRequest, error)
}

const (
	mdmSelfServiceOffersPath     = mdmPackageCatalogueItemPath + "/self-service-offers"
	mdmSelfServiceWithdrawalPath = mdmSelfServiceOffersPath + "/{offerId}/withdrawal"
	mdmSelfServiceRequestsPath   = "/api/v1/mdm/self-service/requests"
	mdmStoreRequestsPath         = "/api/v1/mdm/self-service/store-requests"
	mdmSelfServiceApprovalPath   = mdmSelfServiceRequestsPath + "/{requestId}/approval"
	mdmSelfServiceRejectionPath  = mdmSelfServiceRequestsPath + "/{requestId}/rejection"
	selfServiceDeviceQuery       = "deviceId"
	selfServiceEnrolmentQuery    = "enrolmentId"
	selfServiceSearchQuery       = "search"
	selfServiceStateQuery        = "state"
	systemViewEnrolmentQuery     = "systemViewEnrolmentId"
)

var (
	mdmSelfServiceOfferSchema = strictObject{fields: map[string]strictRule{
		"groupId": {kind: strictString}, "versionPolicy": {kind: strictString}, "revisionId": {kind: strictString}, "approval": {kind: strictString}, "systemViewEnrolmentId": {kind: strictString}, "refreshSystemView": {kind: strictBoolean},
	}, required: required("groupId", "versionPolicy", "approval")}
	mdmSelfServiceEmptySchema     = strictObject{fields: map[string]strictRule{}, required: required()}
	mdmSelfServiceRejectionSchema = strictObject{fields: map[string]strictRule{"reason": {kind: strictString}}, required: required("reason")}
)

func (routes mdmPackageCatalogueRoutes) mountSelfService(router chi.Router, service MDMSelfServiceService) {
	self := mdmSelfServiceRoutes{mdmPackageCatalogueRoutes: routes, service: service}
	router.Method(http.MethodGet, mdmSelfServiceOffersPath, agentOperation{authz.FleetRead, self.offers})
	router.Method(http.MethodPost, mdmSelfServiceOffersPath, agentOperation{authz.OperationsCreate, self.offer})
	router.Method(http.MethodPost, mdmSelfServiceWithdrawalPath, agentOperation{authz.OperationsCreate, self.withdrawOffer})
	router.Method(http.MethodGet, mdmSelfServiceRequestsPath, agentOperation{authz.FleetRead, self.requests})
	router.Method(http.MethodGet, mdmStoreRequestsPath, agentOperation{authz.FleetRead, self.storeRequests})
	router.Method(http.MethodPost, mdmSelfServiceApprovalPath, agentOperation{authz.OperationsCreate, self.approveRequest})
	router.Method(http.MethodPost, mdmSelfServiceRejectionPath, agentOperation{authz.OperationsCreate, self.rejectRequest})
}

type mdmSelfServiceRoutes struct {
	mdmPackageCatalogueRoutes
	service MDMSelfServiceService
}

func (routes mdmSelfServiceRoutes) offers(writer http.ResponseWriter, request *http.Request) {
	item, okItem := catalogueUUID(request, "itemId")
	if !routes.validRead(request, systemViewEnrolmentQuery) || !okItem {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var enrolment uuid.UUID
	if request.URL.RawQuery != "" {
		query, queryErr := url.ParseQuery(request.URL.RawQuery)
		raw := query.Get(systemViewEnrolmentQuery)
		id, err := canonicalid.Read(raw)
		if queryErr != nil || err != nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: systemViewEnrolmentQuery})
			return
		}
		enrolment = id
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.service.ReadSelfServiceOffers(request.Context(), session, item, enrolment)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes mdmSelfServiceRoutes) offer(writer http.ResponseWriter, request *http.Request) {
	item, okItem := catalogueUUID(request, "itemId")
	if !routes.validMutation(request, "application/json") || !okItem {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmSelfServiceOfferSchema)
	if !ok {
		return
	}
	var input pkgcatalogue.OfferInput
	values := []*string{&input.GroupID, &input.VersionPolicy, &input.RevisionID, &input.Approval, &input.SystemViewEnrolmentID}
	for index, name := range []string{"groupId", "versionPolicy", "revisionId", "approval", "systemViewEnrolmentId"} {
		raw, present := fields[name]
		if !present {
			continue
		}
		value, valid := decodeJSONString(raw)
		if !valid || value == "" {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: name})
			return
		}
		*values[index] = value
	}
	if raw, present := fields["refreshSystemView"]; present && json.Unmarshal(raw, &input.RefreshSystemView) != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "refreshSystemView"})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, created, err := routes.service.SetSelfServiceOffer(request.Context(), session, item, input)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeNoStoreJSON(writer, status, result)
}

func (routes mdmSelfServiceRoutes) withdrawOffer(writer http.ResponseWriter, request *http.Request) {
	item, okItem := catalogueUUID(request, "itemId")
	offer, okOffer := catalogueUUID(request, "offerId")
	if !routes.validMutation(request, "application/json") || !okItem || !okOffer {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, ok := routes.browser.strictBody(writer, request, mdmSelfServiceEmptySchema); !ok {
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.service.WithdrawSelfServiceOffer(request.Context(), session, item, offer)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes mdmSelfServiceRoutes) requests(writer http.ResponseWriter, request *http.Request) {
	scope, cursor, ok := routes.requestList(writer, request, true)
	if !ok {
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.service.ReadSelfServiceRequests(request.Context(), session, scope, cursor)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

// storeRequests lists the requests for licensed App Store apps (#4321). They
// need no decision, so there is no route that makes one.
func (routes mdmSelfServiceRoutes) storeRequests(writer http.ResponseWriter, request *http.Request) {
	scope, cursor, ok := routes.requestList(writer, request, false)
	if !ok {
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.service.ReadStoreRequests(request.Context(), session, scope, cursor)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

// requestList reads the query of a requests list: cursor, Mac scope, search,
// and (for managed packages) awaiting-approval vs other state filter.
func (routes mdmSelfServiceRoutes) requestList(writer http.ResponseWriter, request *http.Request, allowState bool) (scope pkgcatalogue.SelfServiceRequestScope, cursor string, ok bool) {
	allowed := []string{"cursor", selfServiceDeviceQuery, selfServiceEnrolmentQuery, selfServiceSearchQuery}
	if allowState {
		allowed = append(allowed, selfServiceStateQuery)
	}
	if !routes.validRead(request, allowed...) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return scope, "", false
	}
	query := request.URL.Query()
	cursor = query.Get("cursor")
	if query.Has("cursor") && cursor == "" {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "cursor"})
		return scope, "", false
	}
	// One Mac is named one way: by its agent device or by its enrolment.
	if query.Has(selfServiceDeviceQuery) && query.Has(selfServiceEnrolmentQuery) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: selfServiceEnrolmentQuery})
		return scope, "", false
	}
	for name, target := range map[string]*uuid.UUID{selfServiceDeviceQuery: &scope.DeviceID, selfServiceEnrolmentQuery: &scope.EnrolmentID} {
		if !query.Has(name) {
			continue
		}
		id, err := canonicalid.Read(query.Get(name))
		if err != nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: name})
			return scope, "", false
		}
		*target = id
	}
	if query.Has(selfServiceSearchQuery) {
		search := query.Get(selfServiceSearchQuery)
		if strings.TrimSpace(search) == "" || !utf8.ValidString(search) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: selfServiceSearchQuery})
			return scope, "", false
		}
		scope.Search = strings.TrimSpace(search)
	}
	if allowState && query.Has(selfServiceStateQuery) {
		state := query.Get(selfServiceStateQuery)
		if state != pkgcatalogue.RequestStateFilterAwaitingApproval && state != pkgcatalogue.RequestStateFilterOther {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: selfServiceStateQuery})
			return scope, "", false
		}
		scope.State = state
	}
	return scope, cursor, true
}

func (routes mdmSelfServiceRoutes) approveRequest(writer http.ResponseWriter, request *http.Request) {
	id, okID := catalogueUUID(request, "requestId")
	if !routes.validMutation(request, "application/json") || !okID {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, ok := routes.browser.strictBody(writer, request, mdmSelfServiceEmptySchema); !ok {
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.service.ApproveSelfServiceRequest(request.Context(), session, id)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes mdmSelfServiceRoutes) rejectRequest(writer http.ResponseWriter, request *http.Request) {
	id, okID := catalogueUUID(request, "requestId")
	if !routes.validMutation(request, "application/json") || !okID {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmSelfServiceRejectionSchema)
	if !ok {
		return
	}
	reason, valid := decodeJSONString(fields["reason"])
	if !valid || reason == "" {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "reason"})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.service.RejectSelfServiceRequest(request.Context(), session, id, reason)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}
