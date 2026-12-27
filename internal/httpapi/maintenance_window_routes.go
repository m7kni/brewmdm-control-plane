package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/maintenancewindow"
)

// MaintenanceWindowService is the browser-facing maintenance-window seam.
// The implementation owns capability checks, scope resolution, and audit
// persistence; this adapter owns only the closed HTTP shapes.
type MaintenanceWindowService interface {
	List(context.Context, auth.Session) ([]maintenancewindow.Record, error)
	Create(context.Context, maintenancewindow.CreateInput) (maintenancewindow.Record, error)
	SetEnabled(context.Context, auth.Session, string, bool) (maintenancewindow.Record, error)
	Delete(context.Context, auth.Session, string) error
	OverrideSchedule(context.Context, auth.Session, string, string, string) error
}

type MaintenanceWindowRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        MaintenanceWindowService
	ExpectedOrigin string
}

func MountMaintenanceWindowRoutes(router chi.Router, config *MaintenanceWindowRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("maintenance-window route dependencies are required")
	}
	routes := maintenanceWindowRoutes{config: *config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/maintenance-windows", agentOperation{authz.OperationsRead, routes.list})
	router.Method(http.MethodPost, "/api/v1/maintenance-windows", agentOperation{authz.OperationsCreate, routes.create})
	router.Method(http.MethodPut, "/api/v1/maintenance-windows/{windowId}", agentOperation{authz.OperationsCreate, routes.setEnabled})
	router.Method(http.MethodDelete, "/api/v1/maintenance-windows/{windowId}", agentOperation{authz.OperationsCreate, routes.delete})
	router.Method(http.MethodPost, "/api/v1/operation-schedules/{scheduleId}/maintenance-override", agentOperation{authz.OperationsCreate, routes.overrideSchedule})
	return nil
}

type maintenanceWindowRoutes struct {
	config  MaintenanceWindowRoutesConfig
	browser ownerEnrollmentRoutes
}

var maintenanceWindowScopeSchema = strictObject{fields: map[string]strictRule{
	"fleetWide": {kind: strictBoolean}, "groupIds": {kind: strictStringArray},
}, required: required("fleetWide", "groupIds")}

var maintenanceWindowCreateSchema = strictObject{fields: map[string]strictRule{
	"name":          {kind: strictString},
	"kind":          {kind: strictString},
	"timeBasis":     {kind: strictString},
	"fixedTimezone": {kind: strictString},
	"fixedStart":    {kind: strictString},
	"fixedEnd":      {kind: strictString},
	"localStart":    {kind: strictString},
	"localEnd":      {kind: strictString},
	"weekdays":      {kind: strictNumber},
	"startMinute":   {kind: strictNumber},
	"endMinute":     {kind: strictNumber},
	"scope":         {kind: strictObjectKind, object: maintenanceWindowScopeSchema},
}, required: required("name", "kind", "timeBasis", "scope")}

var maintenanceWindowEnabledSchema = strictObject{fields: map[string]strictRule{
	"enabled": {kind: strictBoolean},
}, required: required("enabled")}

var maintenanceWindowOverrideSchema = strictObject{fields: map[string]strictRule{
	"confirmation": {kind: strictString}, "reason": {kind: strictString},
}, required: required("confirmation", "reason")}

func (routes maintenanceWindowRoutes) list(writer http.ResponseWriter, request *http.Request) {
	if !routes.validRead(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	items, err := routes.config.Service.List(request.Context(), session)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	if items == nil {
		items = []maintenancewindow.Record{}
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{"items": items})
}

func (routes maintenanceWindowRoutes) create(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.strictBody(writer, request, maintenanceWindowCreateSchema)
	if !ok {
		return
	}
	window, scope, ok := decodeMaintenanceWindowCreate(fields)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	record, err := routes.config.Service.Create(request.Context(), maintenancewindow.CreateInput{Session: session, Window: window, Scope: scope})
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusCreated, map[string]maintenancewindow.Record{"window": record})
}

func (routes maintenanceWindowRoutes) setEnabled(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) || !canonicalid.Valid(chi.URLParam(request, "windowId")) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.strictBody(writer, request, maintenanceWindowEnabledSchema)
	if !ok {
		return
	}
	var enabled bool
	if json.Unmarshal(fields["enabled"], &enabled) != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	record, err := routes.config.Service.SetEnabled(request.Context(), session, chi.URLParam(request, "windowId"), enabled)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]maintenancewindow.Record{"window": record})
}

func (routes maintenanceWindowRoutes) delete(writer http.ResponseWriter, request *http.Request) {
	if !routes.validDelete(request) || !canonicalid.Valid(chi.URLParam(request, "windowId")) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if err := routes.config.Service.Delete(request.Context(), session, chi.URLParam(request, "windowId")); err != nil {
		routes.failure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func (routes maintenanceWindowRoutes) overrideSchedule(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) || !canonicalid.Valid(chi.URLParam(request, "scheduleId")) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.strictBody(writer, request, maintenanceWindowOverrideSchema)
	if !ok {
		return
	}
	confirmation, confirmationOK := decodeJSONString(fields["confirmation"])
	reason, reasonOK := decodeJSONString(fields["reason"])
	if !confirmationOK || !reasonOK || strings.TrimSpace(reason) != reason {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if err := routes.config.Service.OverrideSchedule(request.Context(), session, chi.URLParam(request, "scheduleId"), confirmation, reason); err != nil {
		routes.failure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func (routes maintenanceWindowRoutes) strictBody(writer http.ResponseWriter, request *http.Request, schema strictObject) (map[string]json.RawMessage, bool) {
	return routes.browser.strictBody(writer, request, schema)
}

// validRead accepts the browser's ordinary same-origin GET. Browsers omit the
// Origin header on same-origin GET requests, so requiring it here rejected
// every real page load (BMC-0104.01); Sec-Fetch-Site and Sec-Fetch-Mode still
// close the request shape, and mutations keep the exact Origin requirement.
func (routes maintenanceWindowRoutes) validRead(request *http.Request) bool {
	return request != nil && request.URL.RawQuery == "" && emptyBody(request) &&
		!headerPresent(request, "Content-Type") && !headerPresent(request, "Content-Encoding") && !headerPresent(request, "Idempotency-Key") &&
		ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(request, "Sec-Fetch-Mode", "cors")
}

func (routes maintenanceWindowRoutes) validMutation(request *http.Request) bool {
	return request != nil && routes.browser.validSchemaRequest(request) && !headerPresent(request, "Content-Encoding") && !headerPresent(request, "Idempotency-Key")
}

func (routes maintenanceWindowRoutes) validDelete(request *http.Request) bool {
	return validBodylessBrowserMutation(request, routes.config.ExpectedOrigin)
}

func validBodylessBrowserMutation(request *http.Request, origin string) bool {
	return request != nil && request.URL != nil && request.URL.RawQuery == "" && !request.URL.ForceQuery && emptyBody(request) && !headerPresent(request, "Content-Type") &&
		!headerPresent(request, "Content-Encoding") && !headerPresent(request, "Idempotency-Key") &&
		ownerTransportHeader(request, "Origin", origin) && ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") &&
		ownerTransportHeader(request, "Sec-Fetch-Mode", "cors")
}

func decodeMaintenanceWindowCreate(fields map[string]json.RawMessage) (maintenancewindow.Window, maintenancewindow.Scope, bool) {
	name, nameOK := decodeJSONString(fields["name"])
	kind, kindOK := decodeJSONString(fields["kind"])
	basis, basisOK := decodeJSONString(fields["timeBasis"])
	if !nameOK || !kindOK || !basisOK {
		return maintenancewindow.Window{}, maintenancewindow.Scope{}, false
	}
	scopeFields, err := decodeStrictObject(fields["scope"], maintenanceWindowScopeSchema)
	if err != nil {
		return maintenancewindow.Window{}, maintenancewindow.Scope{}, false
	}
	var scope maintenancewindow.Scope
	if json.Unmarshal(scopeFields["fleetWide"], &scope.FleetWide) != nil || json.Unmarshal(scopeFields["groupIds"], &scope.GroupIDs) != nil {
		return maintenancewindow.Window{}, maintenancewindow.Scope{}, false
	}
	window := maintenancewindow.Window{Name: name, Kind: maintenancewindow.Kind(kind), TimeBasis: maintenancewindow.TimeBasis(basis)}
	var ok bool
	if raw, present := fields["fixedTimezone"]; present {
		window.FixedTimezone, ok = decodeJSONString(raw)
		if !ok {
			return maintenancewindow.Window{}, maintenancewindow.Scope{}, false
		}
	}
	if raw, present := fields["fixedStart"]; present {
		window.FixedStart, ok = decodeUTCInstant(raw)
		if !ok {
			return maintenancewindow.Window{}, maintenancewindow.Scope{}, false
		}
	}
	if raw, present := fields["fixedEnd"]; present {
		window.FixedEnd, ok = decodeUTCInstant(raw)
		if !ok {
			return maintenancewindow.Window{}, maintenancewindow.Scope{}, false
		}
	}
	if raw, present := fields["localStart"]; present {
		window.LocalStart, ok = decodeMaintenanceWindowWallTime(raw)
		if !ok {
			return maintenancewindow.Window{}, maintenancewindow.Scope{}, false
		}
	}
	if raw, present := fields["localEnd"]; present {
		window.LocalEnd, ok = decodeMaintenanceWindowWallTime(raw)
		if !ok {
			return maintenancewindow.Window{}, maintenancewindow.Scope{}, false
		}
	}
	if raw, present := fields["weekdays"]; present {
		value, valid := decodeOwnerOperationInteger(raw)
		if !valid || value < 0 || value > 127 {
			return maintenancewindow.Window{}, maintenancewindow.Scope{}, false
		}
		window.Weekdays = maintenancewindow.WeekdayMask(value)
	}
	if raw, present := fields["startMinute"]; present {
		value, valid := decodeOwnerOperationInteger(raw)
		if !valid || value < 0 {
			return maintenancewindow.Window{}, maintenancewindow.Scope{}, false
		}
		window.StartMinute = int(value)
	}
	if raw, present := fields["endMinute"]; present {
		value, valid := decodeOwnerOperationInteger(raw)
		if !valid || value < 0 {
			return maintenancewindow.Window{}, maintenancewindow.Scope{}, false
		}
		window.EndMinute = int(value)
	}
	return window, scope, true
}

func decodeMaintenanceWindowWallTime(raw json.RawMessage) (time.Time, bool) {
	value, ok := decodeJSONString(raw)
	if !ok {
		return time.Time{}, false
	}
	parsed, err := time.Parse("2006-01-02T15:04:05", value)
	return parsed, err == nil
}

func (routes maintenanceWindowRoutes) failure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, maintenancewindow.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, maintenancewindow.ErrInvalid):
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, maintenancewindow.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, maintenancewindow.ErrConflict):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
