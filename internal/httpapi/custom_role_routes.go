package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/customrole"
)

const (
	customRolesPath      = "/api/v1/access/custom-roles"
	customRoleRevisePath = customRolesPath + "/{roleId}/revise"
	customRoleRetirePath = customRolesPath + "/{roleId}/retire"
)

// CustomRoleService manages role definitions, not assignments to people.
type CustomRoleService interface {
	List(context.Context, auth.Session) (customrole.Catalogue, error)
	Create(context.Context, auth.Session, customrole.Definition) (customrole.Version, error)
	Revise(context.Context, auth.Session, uuid.UUID, int64, customrole.Definition) (customrole.Version, error)
	Retire(context.Context, auth.Session, uuid.UUID, int64) (customrole.Version, error)
}

type customRoleRoutes struct {
	browser ownerEnrollmentRoutes
	service CustomRoleService
}

func (r customRoleRoutes) mount(router chi.Router) {
	router.Method(http.MethodGet, customRolesPath, agentOperation{"", r.list})
	router.Method(http.MethodPost, customRolesPath, agentOperation{"", r.create})
	router.Method(http.MethodPost, customRoleRevisePath, agentOperation{"", r.revise})
	router.Method(http.MethodPost, customRoleRetirePath, agentOperation{"", r.retire})
}

func (r customRoleRoutes) list(w http.ResponseWriter, request *http.Request) {
	origins := request.Header.Values("Origin")
	if !validCustomRoleTransport(request) || !emptyBody(request) || headerPresent(request, "Content-Type") ||
		len(origins) > 1 || (len(origins) == 1 && origins[0] != r.browser.expectedOrigin) ||
		!ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	catalogue, err := r.service.List(request.Context(), session)
	if err != nil {
		writeCustomRoleFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, catalogue)
}

var (
	customRoleCreateBody = strictObject{fields: map[string]strictRule{"name": {kind: strictString}, "capabilities": {kind: strictStringArray}}, required: required("name", "capabilities")}
	customRoleReviseBody = strictObject{fields: map[string]strictRule{"name": {kind: strictString}, "capabilities": {kind: strictStringArray}, "expectedRevision": {kind: strictNumber}}, required: required("name", "capabilities", "expectedRevision")}
	customRoleRetireBody = strictObject{fields: map[string]strictRule{"expectedRevision": {kind: strictNumber}}, required: required("expectedRevision")}
)

func (r customRoleRoutes) create(w http.ResponseWriter, request *http.Request) {
	r.write(w, request, customRoleCreateBody, http.StatusCreated, func(session auth.Session, _ uuid.UUID, _ int64, definition customrole.Definition) (customrole.Version, error) {
		return r.service.Create(request.Context(), session, definition)
	})
}

func (r customRoleRoutes) revise(w http.ResponseWriter, request *http.Request) {
	r.write(w, request, customRoleReviseBody, http.StatusOK, func(session auth.Session, id uuid.UUID, expected int64, definition customrole.Definition) (customrole.Version, error) {
		return r.service.Revise(request.Context(), session, id, expected, definition)
	})
}

func (r customRoleRoutes) retire(w http.ResponseWriter, request *http.Request) {
	r.write(w, request, customRoleRetireBody, http.StatusOK, func(session auth.Session, id uuid.UUID, expected int64, _ customrole.Definition) (customrole.Version, error) {
		return r.service.Retire(request.Context(), session, id, expected)
	})
}

func validCustomRoleTransport(request *http.Request) bool {
	return request.URL.RawQuery == "" && !request.URL.ForceQuery && !headerPresent(request, "Content-Encoding") &&
		!headerPresent(request, "Idempotency-Key") && !headerPresent(request, "Authorization")
}

func (r customRoleRoutes) write(w http.ResponseWriter, request *http.Request, schema strictObject, status int, change func(auth.Session, uuid.UUID, int64, customrole.Definition) (customrole.Version, error)) {
	if !validCustomRoleTransport(request) || !r.browser.validSchemaRequest(request) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := readStrictBody(w, request, schema, int64(browserauth.BrowserAuthOuterIngressBytes))
	if !ok {
		return
	}
	var id uuid.UUID
	var expected int64
	if revision, present := fields["expectedRevision"]; present {
		rawID := chi.URLParam(request, "roleId")
		if !canonicalid.Valid(rawID) || json.Unmarshal(revision, &expected) != nil || expected < 1 {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		id, _ = canonicalid.Read(rawID)
	}
	var definition customrole.Definition
	if name, present := fields["name"]; present {
		if json.Unmarshal(name, &definition.Name) != nil || json.Unmarshal(fields["capabilities"], &definition.Capabilities) != nil {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	version, err := change(session, id, expected, definition)
	if err != nil {
		writeCustomRoleFailure(w, err)
		return
	}
	writeNoStoreJSON(w, status, version)
}

func writeCustomRoleFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, customrole.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, customrole.ErrInvalidName):
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]string{"error": "custom-role-invalid-name"})
	case errors.Is(err, customrole.ErrInvalidSet):
		writeNoStoreJSON(w, http.StatusBadRequest, map[string]string{"error": "custom-role-invalid-permissions"})
	case errors.Is(err, customrole.ErrNotFound):
		writeNoStoreJSON(w, http.StatusNotFound, map[string]string{"error": "custom-role-not-found"})
	case errors.Is(err, customrole.ErrInUse):
		writeNoStoreJSON(w, http.StatusConflict, map[string]string{"error": "custom-role-in-use"})
	case errors.Is(err, customrole.ErrRetired):
		writeNoStoreJSON(w, http.StatusConflict, map[string]string{"error": "custom-role-retired"})
	case errors.Is(err, customrole.ErrRevision):
		writeNoStoreJSON(w, http.StatusConflict, map[string]string{"error": "custom-role-stale"})
	case errors.Is(err, customrole.ErrNameInUse):
		writeNoStoreJSON(w, http.StatusConflict, map[string]string{"error": "custom-role-name-in-use"})
	case errors.Is(err, customrole.ErrLimit):
		writeNoStoreJSON(w, http.StatusConflict, map[string]string{"error": "custom-role-limit"})
	default:
		writeFailure(w, FailureSet{Dependency: err})
	}
}
