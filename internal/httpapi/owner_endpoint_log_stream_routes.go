package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointlogstream"
	endpointlogcontract "github.com/m7kni/brewmdm-protocol/go/endpointlogstream"
)

type OwnerEndpointLogStreamService interface {
	ConfigureResult(context.Context, auth.Session, endpointlogstream.Configuration) (endpointlogstream.Configuration, error)
	OwnerConfiguration(context.Context, auth.Session, string) (endpointlogstream.Configuration, error)
	Query(context.Context, auth.Session, endpointlogstream.Query) (endpointlogstream.QueryResult, error)
}
type OwnerEndpointLogStreamRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        OwnerEndpointLogStreamService
	ExpectedOrigin string
}

func MountOwnerEndpointLogStreamRoutes(r chi.Router, c OwnerEndpointLogStreamRoutesConfig) error {
	if r == nil || c.Sessions == nil || c.Service == nil || !validHTTPSOrigin(c.ExpectedOrigin) {
		return errors.New("endpoint log stream owner dependencies are required")
	}
	x := ownerEndpointLogStreamRoutes{ownerEnrollmentRoutes{sessions: c.Sessions, expectedOrigin: c.ExpectedOrigin}, c.Service}
	r.Method(http.MethodPut, "/api/v1/devices/{deviceId}/endpoint-log-stream", agentOperation{authz.DiagnosticsManage, x.configure})
	r.Method(http.MethodGet, "/api/v1/devices/{deviceId}/endpoint-log-stream", agentOperation{authz.DiagnosticsManage, x.configuration})
	r.Method(http.MethodGet, "/api/v1/devices/{deviceId}/endpoint-log-stream/records", agentOperation{authz.DiagnosticsManage, x.query})
	return nil
}

type ownerEndpointLogStreamRoutes struct {
	browser ownerEnrollmentRoutes
	service OwnerEndpointLogStreamService
}

func (x ownerEndpointLogStreamRoutes) configure(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "deviceId")
	if !canonicalid.Valid(id) || !x.browser.validSchemaRequest(r) || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	fields, e := decodeStrictObjectMust(r, map[string]strictRule{"state": {kind: strictString}, "expiresInSeconds": {kind: strictNumber}, "expectedRevision": {kind: strictNumber}})
	if e != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	state, ok := decodeJSONString(fields["state"])
	seconds, ok2 := decodeJSONUint(fields["expiresInSeconds"])
	expectedRevision, ok3 := decodeJSONUint(fields["expectedRevision"])
	if !ok || !ok2 || !ok3 || (state != "enabled" && state != "disabled") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	if seconds == 0 || seconds > endpointlogcontract.EndpointLogStreamV1ConfigurationMaximumLifetimeSeconds || expectedRevision >= uint64(^uint64(0)>>1) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	input := endpointlogstream.Configuration{DeviceID: id, State: state, RetentionClass: "diagnostic", ExpectedRevision: int64(expectedRevision), ExpiresInSeconds: seconds}
	persisted, e := x.service.ConfigureResult(r.Context(), s, input)
	if e != nil {
		x.failure(w, e)
		return
	}
	if !validOwnerEndpointLogStreamConfiguration(persisted, id) {
		x.failure(w, endpointlogstream.ErrUnavailable)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, ownerEndpointLogStreamConfigurationResponse(persisted))
}

func (x ownerEndpointLogStreamRoutes) configuration(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "deviceId")
	if !canonicalid.Valid(id) || r.URL.RawQuery != "" || headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	configuration, e := x.service.OwnerConfiguration(r.Context(), s, id)
	if e != nil {
		x.failure(w, e)
		return
	}
	if !validOwnerEndpointLogStreamConfiguration(configuration, id) {
		x.failure(w, endpointlogstream.ErrUnavailable)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, ownerEndpointLogStreamConfigurationResponse(configuration))
}
func (x ownerEndpointLogStreamRoutes) query(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "deviceId")
	parameters, parseErr := url.ParseQuery(r.URL.RawQuery)
	if !canonicalid.Valid(id) || parameters.Get("from") == "" || parameters.Get("to") == "" || headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	// Legacy selectors still take their first value. Reject an exact selector
	// anywhere in a repeated cause parameter, including behind a legacy value.
	if parseErr != nil || len(parameters["cause"]) > 1 {
		exactCauses := endpointlogstream.ExactQueryCauses()
		for _, value := range parameters["cause"] {
			if slices.Contains(exactCauses, value) {
				writeFailure(w, FailureSet{Schema: errInvalidRequest})
				return
			}
		}
	}
	from, e := time.Parse(time.RFC3339, parameters.Get("from"))
	to, e2 := time.Parse(time.RFC3339, parameters.Get("to"))
	if e != nil || e2 != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, e := x.service.Query(r.Context(), s, endpointlogstream.Query{DeviceID: id, From: from, To: to, Component: parameters.Get("component"), Event: parameters.Get("event"), Stage: parameters.Get("stage"), Cause: parameters.Get("cause"), Disposition: parameters.Get("disposition")})
	if e != nil {
		x.failure(w, e)
		return
	}
	records := result.Records
	if records == nil {
		records = []endpointlogstream.Record{}
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"records": records, "truncated": result.Truncated})
}
func (x ownerEndpointLogStreamRoutes) failure(w http.ResponseWriter, err error) {
	if errors.Is(err, endpointlogstream.ErrConflict) {
		writeNoStoreJSON(w, http.StatusConflict, map[string]string{"error": "conflict"})
		return
	}
	if errors.Is(err, endpointlogstream.ErrRefused) {
		writeFailure(w, FailureSet{Authorization: err})
		return
	}
	if errors.Is(err, endpointlogstream.ErrUnavailable) {
		writeFailure(w, FailureSet{Dependency: err})
		return
	}
	if errors.Is(err, endpointlogstream.ErrInvalid) {
		writeFailure(w, FailureSet{Schema: err})
		return
	}
	writeFailure(w, FailureSet{Dependency: err})
}
func decodeStrictObjectMust(r *http.Request, fields map[string]strictRule) (map[string]json.RawMessage, error) {
	if r.Body == nil {
		return nil, errors.New("missing body")
	}
	raw, e := io.ReadAll(http.MaxBytesReader(nil, r.Body, 1<<20))
	if e != nil {
		return nil, e
	}
	return decodeStrictObject(raw, strictObject{fields: fields, required: required("state", "expiresInSeconds", "expectedRevision")})
}

func validOwnerEndpointLogStreamConfiguration(configuration endpointlogstream.Configuration, deviceID string) bool {
	if configuration.DeviceID != deviceID ||
		(configuration.State != "disabled" && configuration.State != "enabled") ||
		(configuration.RetentionClass != "diagnostic" && configuration.RetentionClass != "audit") ||
		configuration.Revision < 0 {
		return false
	}
	if configuration.Revision == 0 {
		return configuration.State == "disabled" && configuration.IssuedAt.IsZero() && configuration.ExpiresAt.IsZero()
	}
	issuedAt, expiresAt := configuration.IssuedAt.UTC(), configuration.ExpiresAt.UTC()
	return !issuedAt.IsZero() && !expiresAt.IsZero() && expiresAt.After(issuedAt) &&
		expiresAt.Sub(issuedAt) <= time.Duration(endpointlogcontract.EndpointLogStreamV1ConfigurationMaximumLifetimeSeconds)*time.Second
}

func ownerEndpointLogStreamConfigurationResponse(configuration endpointlogstream.Configuration) map[string]any {
	value := map[string]any{
		"state":    configuration.State,
		"revision": configuration.Revision,
	}
	if configuration.Revision > 0 {
		value["issuedAt"] = configuration.IssuedAt.UTC().Format(time.RFC3339Nano)
		value["expiresAt"] = configuration.ExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	return map[string]any{"configuration": value}
}
