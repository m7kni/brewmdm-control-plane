package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/brewconfiguration"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type OwnerBrewConfigurationService interface {
	Create(context.Context, auth.Session, brewconfiguration.CreateInput) (brewconfiguration.Set, error)
	List(context.Context, auth.Session) ([]brewconfiguration.Set, error)
	EndpointStates(context.Context, auth.Session) ([]brewconfiguration.EndpointState, error)
}
type OwnerBrewConfigurationRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        OwnerBrewConfigurationService
	ExpectedOrigin string
}

func MountOwnerBrewConfigurationRoutes(router chi.Router, config OwnerBrewConfigurationRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("brew configuration owner dependencies are required")
	}
	routes := ownerBrewConfigurationRoutes{browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}, service: config.Service}
	router.Method(http.MethodGet, "/api/v1/brew-configuration", agentOperation{authz.BrewConfigurationRead, routes.list})
	router.Method(http.MethodPost, "/api/v1/brew-configuration", agentOperation{authz.BrewConfigurationManage, routes.create})
	router.Method(http.MethodGet, "/api/v1/brew-configuration/effective", agentOperation{authz.BrewConfigurationRead, routes.effective})
	return nil
}
func (x ownerBrewConfigurationRoutes) effective(w http.ResponseWriter, r *http.Request) {
	if !x.validRead(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	result, err := x.service.EndpointStates(r.Context(), session)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"items": result})
}

type ownerBrewConfigurationRoutes struct {
	browser ownerEnrollmentRoutes
	service OwnerBrewConfigurationService
}

func (x ownerBrewConfigurationRoutes) validRead(r *http.Request) bool {
	return r != nil && len(r.URL.Query()) == 0 && !headerPresent(r, "Content-Type") && !headerPresent(r, "Content-Encoding") && !headerPresent(r, "Idempotency-Key") && ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(r, "Sec-Fetch-Mode", "cors")
}
func (x ownerBrewConfigurationRoutes) list(w http.ResponseWriter, r *http.Request) {
	if !x.validRead(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	result, err := x.service.List(r.Context(), session)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"items": result})
}
func (x ownerBrewConfigurationRoutes) create(w http.ResponseWriter, r *http.Request) {
	if !x.browser.validSchemaRequest(r) || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(protocol.BrewConfigurationV3OuterIngressBytes)))
	if err != nil || validateRawJSONEncoding(raw) != nil || uniqueCohortJSON(json.NewDecoder(bytes.NewReader(raw)), 0, protocol.BrewConfigurationV3NestingDepth) != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body struct {
		TargetGroup *brewconfiguration.TargetGroup        `json:"targetGroup"`
		Settings    []protocol.BrewConfigurationSettingV1 `json:"settings"`
		Proxy       *protocol.BrewConfigurationProxyV3    `json:"proxy"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&body) != nil || decoder.More() {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object["targetGroup"] == nil || object["settings"] == nil || !validBrewProxyShape(object) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	result, err := x.service.Create(r.Context(), session, brewconfiguration.CreateInput{TargetGroup: body.TargetGroup, Settings: body.Settings, Proxy: body.Proxy})
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusCreated, result)
}

// Omission clears the proxy. Reject nulls, aliases and unknown fields rather
// than allowing the typed decoder to silently discard or merge them.
func validBrewProxyShape(object map[string]json.RawMessage) bool {
	raw, ok := object["proxy"]
	if !ok {
		return len(object) == 2
	}
	fields, err := decodeStrictObject(raw, strictObject{fields: map[string]strictRule{
		"https_proxy": {kind: strictString}, "http_proxy": {kind: strictString}, "all_proxy": {kind: strictString}, "no_proxy": {kind: strictString},
	}})
	return len(object) == 3 && err == nil && len(fields) > 0
}

func (x ownerBrewConfigurationRoutes) failure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, brewconfiguration.ErrInvalidInput):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, brewconfiguration.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	default:
		writeFailure(w, FailureSet{Dependency: err})
	}
}
