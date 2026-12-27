package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/diagnostics"
	"github.com/m7kni/brewmdm-protocol/go/agentdiagnostics"
)

type OwnerDiagnosticsService interface {
	ListOverrides(context.Context, auth.Session, string, string) (diagnostics.OverridePage, error)
	SetFleet(context.Context, auth.Session, diagnostics.Levels, uint64) error
	SetDevice(context.Context, auth.Session, string, diagnostics.Levels, uint64) error
	SetGroup(context.Context, auth.Session, string, diagnostics.Levels, uint64) error
	ClearFleet(context.Context, auth.Session) error
	ClearDevice(context.Context, auth.Session, string) error
	ClearGroup(context.Context, auth.Session, string) error
	Fleet(context.Context, auth.Session) (diagnostics.Configuration, error)
	Device(context.Context, auth.Session, string) (diagnostics.Configuration, error)
	Group(context.Context, auth.Session, string) (diagnostics.Configuration, error)
}
type OwnerDiagnosticsRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        OwnerDiagnosticsService
	ExpectedOrigin string
}

func MountOwnerDiagnosticsRoutes(r chi.Router, c OwnerDiagnosticsRoutesConfig) error {
	if r == nil || c.Sessions == nil || c.Service == nil || !validHTTPSOrigin(c.ExpectedOrigin) {
		return errors.New("diagnostics owner dependencies are required")
	}
	x := ownerDiagnosticsRoutes{ownerEnrollmentRoutes{sessions: c.Sessions, expectedOrigin: c.ExpectedOrigin}, c.Service}
	r.Method(http.MethodGet, "/api/v1/diagnostics-levels", agentOperation{authz.EndpointUpdateRead, x.fleetGet})
	r.Method(http.MethodGet, "/api/v1/diagnostics-levels/overrides", agentOperation{authz.EndpointUpdateRead, x.overridesGet})
	r.Method(http.MethodPut, "/api/v1/diagnostics-levels", agentOperation{authz.DiagnosticsManage, x.fleetPut})
	r.Method(http.MethodDelete, "/api/v1/diagnostics-levels", agentOperation{authz.DiagnosticsManage, x.fleetDelete})
	r.Method(http.MethodGet, "/api/v1/devices/{deviceId}/diagnostics-levels", agentOperation{authz.EndpointUpdateRead, x.deviceGet})
	r.Method(http.MethodPut, "/api/v1/devices/{deviceId}/diagnostics-levels", agentOperation{authz.DiagnosticsManage, x.devicePut})
	r.Method(http.MethodDelete, "/api/v1/devices/{deviceId}/diagnostics-levels", agentOperation{authz.DiagnosticsManage, x.deviceDelete})
	r.Method(http.MethodGet, "/api/v1/device-groups/{groupId}/diagnostics-levels", agentOperation{authz.EndpointUpdateRead, x.groupGet})
	r.Method(http.MethodPut, "/api/v1/device-groups/{groupId}/diagnostics-levels", agentOperation{authz.DiagnosticsManage, x.groupPut})
	r.Method(http.MethodDelete, "/api/v1/device-groups/{groupId}/diagnostics-levels", agentOperation{authz.DiagnosticsManage, x.groupDelete})
	return nil
}

func (x ownerDiagnosticsRoutes) overridesGet(w http.ResponseWriter, r *http.Request) {
	if !validDiagnosticsOverrideQuery(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	page, err := x.service.ListOverrides(r.Context(), s, r.URL.Query().Get("groupAfter"), r.URL.Query().Get("deviceAfter"))
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, OwnerDiagnosticsOverrideResponse(page))
}

// OwnerDiagnosticsOverrideResponse is the server-owned projection used by the
// route and by the console's generated exact-response fixture.
func OwnerDiagnosticsOverrideResponse(page diagnostics.OverridePage) map[string]any {
	project := func(items []diagnostics.OverrideEntry) []map[string]any {
		result := make([]map[string]any, 0, len(items))
		for _, item := range items {
			result = append(result, map[string]any{"id": item.ID, "name": item.Name,
				"levels":   map[string]string{"daemon": string(item.Levels.Daemon), "containment": string(item.Levels.Containment), "rootHelper": string(item.Levels.RootHelper)},
				"issuedAt": item.IssuedAt.Unix(), "expiresAt": item.ExpiresAt.Unix()})
		}
		return result
	}
	return map[string]any{"groups": project(page.Groups), "devices": project(page.Devices), "nextGroupCursor": page.NextGroupCursor, "nextDeviceCursor": page.NextDeviceCursor}
}

func validDiagnosticsOverrideQuery(r *http.Request) bool {
	if r == nil {
		return false
	}
	if headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || !ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(r, "Sec-Fetch-Mode", "cors") {
		return false
	}
	for key, values := range r.URL.Query() {
		if (key != "groupAfter" && key != "deviceAfter") || len(values) != 1 || !canonicalid.Valid(values[0]) {
			return false
		}
	}
	return true
}

type ownerDiagnosticsRoutes struct {
	browser ownerEnrollmentRoutes
	service OwnerDiagnosticsService
}

var diagnosticsLevelsSchema = strictObject{fields: map[string]strictRule{"daemon": {kind: strictString}, "containment": {kind: strictString}, "rootHelper": {kind: strictString}}, required: required("daemon", "containment", "rootHelper")}
var diagnosticsPutSchema = strictObject{fields: map[string]strictRule{"levels": {kind: strictObjectKind, object: diagnosticsLevelsSchema}, "expiresInSeconds": {kind: strictNumber}}, required: required("levels", "expiresInSeconds")}

func (x ownerDiagnosticsRoutes) get(w http.ResponseWriter, r *http.Request, target string) {
	id := ""
	switch target {
	case "device":
		id = chi.URLParam(r, "deviceId")
	case "group":
		id = chi.URLParam(r, "groupId")
	}
	if !x.validRead(r) || (target != "fleet" && !canonicalid.Valid(id)) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	var v diagnostics.Configuration
	var e error
	switch target {
	case "device":
		v, e = x.service.Device(r.Context(), s, id)
	case "group":
		v, e = x.service.Group(r.Context(), s, id)
	default:
		v, e = x.service.Fleet(r.Context(), s)
	}
	if e != nil {
		x.failure(w, e)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, OwnerDiagnosticsResponse(v, true))
}
func (x ownerDiagnosticsRoutes) fleetGet(w http.ResponseWriter, r *http.Request) {
	x.get(w, r, "fleet")
}
func (x ownerDiagnosticsRoutes) deviceGet(w http.ResponseWriter, r *http.Request) {
	x.get(w, r, "device")
}
func (x ownerDiagnosticsRoutes) groupGet(w http.ResponseWriter, r *http.Request) {
	x.get(w, r, "group")
}
func (x ownerDiagnosticsRoutes) put(w http.ResponseWriter, r *http.Request, target string) {
	id := ""
	switch target {
	case "device":
		id = chi.URLParam(r, "deviceId")
	case "group":
		id = chi.URLParam(r, "groupId")
	}
	if !x.validMutation(r) || (target != "fleet" && !canonicalid.Valid(id)) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := x.strict(r, diagnosticsPutSchema)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	levels, ok := decodeLevels(fields["levels"])
	seconds, ok2 := decodeJSONUint(fields["expiresInSeconds"])
	if !ok || !ok2 {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	var e error
	switch target {
	case "device":
		e = x.service.SetDevice(r.Context(), s, id, levels, seconds)
	case "group":
		e = x.service.SetGroup(r.Context(), s, id, levels, seconds)
	default:
		e = x.service.SetFleet(r.Context(), s, levels, seconds)
	}
	if e != nil {
		x.failure(w, e)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
func (x ownerDiagnosticsRoutes) fleetPut(w http.ResponseWriter, r *http.Request) {
	x.put(w, r, "fleet")
}
func (x ownerDiagnosticsRoutes) devicePut(w http.ResponseWriter, r *http.Request) {
	x.put(w, r, "device")
}
func (x ownerDiagnosticsRoutes) groupPut(w http.ResponseWriter, r *http.Request) {
	x.put(w, r, "group")
}
func (x ownerDiagnosticsRoutes) del(w http.ResponseWriter, r *http.Request, target string) {
	id := ""
	switch target {
	case "device":
		id = chi.URLParam(r, "deviceId")
	case "group":
		id = chi.URLParam(r, "groupId")
	}
	if !x.validMutation(r) || (target != "fleet" && !canonicalid.Valid(id)) || !emptyBody(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	var e error
	switch target {
	case "device":
		e = x.service.ClearDevice(r.Context(), s, id)
	case "group":
		e = x.service.ClearGroup(r.Context(), s, id)
	default:
		e = x.service.ClearFleet(r.Context(), s)
	}
	if e != nil {
		x.failure(w, e)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
func (x ownerDiagnosticsRoutes) fleetDelete(w http.ResponseWriter, r *http.Request) {
	x.del(w, r, "fleet")
}
func (x ownerDiagnosticsRoutes) deviceDelete(w http.ResponseWriter, r *http.Request) {
	x.del(w, r, "device")
}
func (x ownerDiagnosticsRoutes) groupDelete(w http.ResponseWriter, r *http.Request) {
	x.del(w, r, "group")
}
func (x ownerDiagnosticsRoutes) validMutation(r *http.Request) bool {
	return x.browser.validSchemaRequest(r) && !headerPresent(r, "Content-Encoding") && !headerPresent(r, "Idempotency-Key")
}
func (x ownerDiagnosticsRoutes) validRead(r *http.Request) bool {
	return r != nil && len(r.URL.Query()) == 0 && !headerPresent(r, "Content-Type") && !headerPresent(r, "Content-Encoding") && !headerPresent(r, "Idempotency-Key") && ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(r, "Sec-Fetch-Mode", "cors")
}
func (x ownerDiagnosticsRoutes) strict(r *http.Request, s strictObject) (map[string]json.RawMessage, bool) {
	if r.Body == nil {
		return nil, false
	}
	raw, e := ioReadAllLimit(r)
	if e != nil {
		return nil, false
	}
	v, e := decodeStrictObject(raw, s)
	return v, e == nil
}
func ioReadAllLimit(r *http.Request) ([]byte, error) {
	return io.ReadAll(http.MaxBytesReader(nil, r.Body, int64(agentdiagnostics.AgentDiagnosticsV1OuterIngressBytes)))
}
func decodeJSONUint(raw json.RawMessage) (uint64, bool) {
	value, err := strconv.ParseUint(string(raw), 10, 64)
	return value, err == nil
}
func decodeLevels(raw json.RawMessage) (diagnostics.Levels, bool) {
	v, e := decodeStrictObject(raw, diagnosticsLevelsSchema)
	if e != nil {
		return diagnostics.Levels{}, false
	}
	a, ao := decodeJSONString(v["daemon"])
	b, bo := decodeJSONString(v["containment"])
	c, co := decodeJSONString(v["rootHelper"])
	z := diagnostics.Levels{Daemon: agentdiagnostics.LevelV1(a), Containment: agentdiagnostics.LevelV1(b), RootHelper: agentdiagnostics.LevelV1(c)}
	return z, ao && bo && co && agentdiagnostics.ValidLevelV1(z.Daemon) && agentdiagnostics.ValidLevelV1(z.Containment) && agentdiagnostics.ValidLevelV1(z.RootHelper)
}

// OwnerDiagnosticsResponse is the server-owned public response projection for
// diagnostics reads. It is shared with the console contract fixture generator.
func OwnerDiagnosticsResponse(v diagnostics.Configuration, source bool) map[string]any {
	m := map[string]any{"levels": map[string]string{"daemon": string(v.Levels.Daemon), "containment": string(v.Levels.Containment), "rootHelper": string(v.Levels.RootHelper)}, "issuedAt": v.IssuedAt.Unix(), "expiresAt": v.ExpiresAt.Unix()}
	if source {
		m["source"] = v.Source
	}
	return m
}
func (x ownerDiagnosticsRoutes) failure(w http.ResponseWriter, e error) {
	switch {
	case errors.Is(e, diagnostics.ErrInvalidInput):
		writeFailure(w, FailureSet{Schema: e})
	case errors.Is(e, diagnostics.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: e})
	case errors.Is(e, diagnostics.ErrNotFound):
		writeFailure(w, FailureSet{Resource: e})
	default:
		writeFailure(w, FailureSet{Dependency: diagnostics.ErrUnavailable})
	}
}
