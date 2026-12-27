package httpapi

import (
	"context"
	"encoding/json"
	strictjson "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type OwnerCustomAttributeService interface {
	Create(context.Context, auth.Session, uint64, []customattribute.Definition) (customattribute.Definitions, error)
	List(context.Context, auth.Session) (customattribute.Definitions, []customattribute.Value, error)
	ListDevice(context.Context, auth.Session, string) (customattribute.Definitions, []customattribute.Value, error)
	SetAdminValue(context.Context, auth.Session, customattribute.AdminValueChange) error
	ImportAdminValues(context.Context, auth.Session, string) error
}
type OwnerCustomAttributeRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        OwnerCustomAttributeService
	ExpectedOrigin string
}

func MountOwnerCustomAttributeRoutes(router chi.Router, config OwnerCustomAttributeRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("custom attribute owner dependencies are required")
	}
	routes := ownerCustomAttributeRoutes{browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}, service: config.Service}
	router.Method(http.MethodGet, "/api/v1/custom-attributes", agentOperation{authz.CustomAttributesRead, routes.list})
	router.Method(http.MethodPost, "/api/v1/custom-attributes", agentOperation{authz.CustomAttributesManage, routes.create})
	router.Method(http.MethodPut, "/api/v1/custom-attributes/values", agentOperation{authz.CustomAttributesManage, routes.setValue})
	router.Method(http.MethodPost, "/api/v1/custom-attributes/values/import", agentOperation{authz.CustomAttributesManage, routes.importValues})
	return nil
}

type ownerCustomAttributeRoutes struct {
	browser ownerEnrollmentRoutes
	service OwnerCustomAttributeService
}

func (x ownerCustomAttributeRoutes) list(w http.ResponseWriter, r *http.Request) {
	if !x.validRead(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	// A single canonical UUID needs no escaping. Check the entire raw query:
	// URL.Query silently discards malformed fields, potentially widening a read.
	deviceID, filtered := strings.CutPrefix(r.URL.RawQuery, "deviceId=")
	if r.URL.RawQuery != "" && (!filtered || !canonicalid.Valid(deviceID)) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	var definitions customattribute.Definitions
	var values []customattribute.Value
	var err error
	if filtered {
		definitions, values, err = x.service.ListDevice(r.Context(), session, deviceID)
	} else {
		definitions, values, err = x.service.List(r.Context(), session)
	}
	if err != nil {
		if errors.Is(err, customattribute.ErrNotFound) {
			writeFailure(w, FailureSet{Resource: err})
			return
		}
		x.failure(w, err)
		return
	}
	if definitions.Definitions == nil {
		definitions.Definitions = []customattribute.Definition{}
	}
	if values == nil {
		values = []customattribute.Value{}
	}
	body := map[string]any{"definitions": definitions, "values": values}
	if len(definitions.SkippedTargets) != 0 {
		body["skippedTargets"] = definitions.SkippedTargets
	}
	writeNoStoreJSON(w, http.StatusOK, body)
}
func (x ownerCustomAttributeRoutes) create(w http.ResponseWriter, r *http.Request) {
	if !x.browser.validSchemaRequest(r) || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(protocol.CustomAttributesV1OuterIngressBytes)))
	if err != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body struct {
		ExpectedRevision *uint64                      `json:"expectedRevision"`
		Definitions      []customattribute.Definition `json:"definitions"`
	}
	// Reject malformed Unicode before a lossy conversion can substitute
	// replacement characters in the script revision that will be signed.
	if strictjson.Unmarshal(raw, &body, strictjson.RejectUnknownMembers(true)) != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	var exact map[string]json.RawMessage
	if json.Unmarshal(raw, &exact) != nil || len(exact) != 2 || exact["definitions"] == nil || body.ExpectedRevision == nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	result, err := x.service.Create(r.Context(), session, *body.ExpectedRevision, body.Definitions)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusCreated, result)
}
func (x ownerCustomAttributeRoutes) setValue(w http.ResponseWriter, r *http.Request) {
	if len(r.URL.Query()) != 0 || !x.browser.validSchemaRequest(r) || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(protocol.CustomAttributesV1OuterIngressBytes)))
	var change customattribute.AdminValueChange
	if err != nil || strictjson.Unmarshal(raw, &change, strictjson.RejectUnknownMembers(true)) != nil || len(change.Value) == 0 {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	if err := x.service.SetAdminValue(r.Context(), session, change); err != nil {
		x.failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (x ownerCustomAttributeRoutes) importValues(w http.ResponseWriter, r *http.Request) {
	if len(r.URL.Query()) != 0 || !x.browser.validSchemaRequest(r) || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(protocol.CustomAttributesV1OuterIngressBytes)))
	var body struct {
		CSV string `json:"csv"`
	}
	if err != nil || strictjson.Unmarshal(raw, &body, strictjson.RejectUnknownMembers(true)) != nil || body.CSV == "" {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	if err := x.service.ImportAdminValues(r.Context(), session, body.CSV); err != nil {
		x.failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (x ownerCustomAttributeRoutes) validRead(r *http.Request) bool {
	return r != nil && !r.URL.ForceQuery && !headerPresent(r, "Content-Type") && !headerPresent(r, "Content-Encoding") && !headerPresent(r, "Idempotency-Key") && ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(r, "Sec-Fetch-Mode", "cors")
}
func (x ownerCustomAttributeRoutes) failure(w http.ResponseWriter, err error) {
	if errors.Is(err, customattribute.ErrScriptBodyMark) {
		writeFailure(w, FailureSet{Schema: errScriptBodyMark, Parameter: "body"})
	} else if errors.Is(err, customattribute.ErrInvalidInput) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	} else if errors.Is(err, customattribute.ErrForbidden) {
		writeFailure(w, FailureSet{Authentication: err})
	} else if errors.Is(err, customattribute.ErrRevisionConflict) {
		writeFailure(w, FailureSet{State: err})
	} else {
		writeFailure(w, FailureSet{Dependency: err})
	}
}
