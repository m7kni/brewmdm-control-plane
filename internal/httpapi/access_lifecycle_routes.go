package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	strictjson "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"slices"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// AccessLifecycleService checks the caller and subject again under lock.
type AccessLifecycleService interface {
	SetAssignments(context.Context, auth.Session, string, access.AssignmentSet) (access.AssignmentProjection, error)
	ChangeLifecycle(context.Context, auth.Session, string, string) error
	ReleaseGains(context.Context, auth.Session) (access.ReleaseGainsView, error)
	Preassign(context.Context, auth.Session, access.PreassignRequest) (access.PreassignResult, error)
}

type AccessLifecycleRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        AccessLifecycleService
	CustomRoles    CustomRoleService
	ExpectedOrigin string
	// The identity provider supplies the name of everyone who signs in.
	oidcOnly bool
}

// MountAccessLifecycleRoutes mounts the console's personal access controls.
func MountAccessLifecycleRoutes(router chi.Router, config *AccessLifecycleRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("complete access lifecycle route dependencies are required")
	}
	routes := accessLifecycleRoutes{browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}, service: config.Service}
	router.Method(http.MethodPut, "/api/v1/access/users/{userId}/assignments", agentOperation{authz.AccessMutate, routes.setAssignments})
	router.Method(http.MethodPost, "/api/v1/access/users/{userId}/lifecycle", agentOperation{authz.AccessMutate, routes.changeLifecycle})
	router.Method(http.MethodPost, "/api/v1/access/users", agentOperation{authz.AccessMutate, routes.preassign})
	router.Method(http.MethodGet, "/api/v1/access/release-gains", agentOperation{"", routes.releaseGains})
	if config.CustomRoles != nil {
		customRoleRoutes{browser: routes.browser, service: config.CustomRoles}.mount(router)
	}
	if _, ok := config.Service.(interface {
		SetNativeDisplayName(context.Context, auth.Session, string, *string) error
	}); ok && !config.oidcOnly {
		router.Put("/api/v1/access/users/{userId}/display-name", routes.setDisplayName)
	}
	return nil
}

type accessLifecycleRoutes struct {
	browser ownerEnrollmentRoutes
	service AccessLifecycleService
}

func (routes accessLifecycleRoutes) releaseGains(w http.ResponseWriter, request *http.Request) {
	if !validOwnerOrAgentGET(request, routes.browser.expectedOrigin) || headerPresent(request, "Authorization") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	view, err := routes.service.ReleaseGains(request.Context(), session)
	if err != nil {
		routes.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, view)
}

// No assignment or mapping request accepts null. In particular, null must not
// collapse to an omitted field and turn an empty group limit into fleet access.
func decodeAccessRequest(request *http.Request, dst any, limit int64) bool {
	if request.URL.RawQuery != "" || request.URL.ForceQuery || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || headerPresent(request, "Authorization") || !exactSingletonHeader(request, "Content-Type", "application/json") || request.Body == nil {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, limit+1))
	if err != nil || int64(len(raw)) > limit || strictjson.Unmarshal(raw, dst, strictjson.RejectUnknownMembers(true)) != nil {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	for {
		token, err := decoder.Token()
		if err != nil {
			return err == io.EOF
		}
		if token == nil || token == "" {
			return false
		}
	}
}

func validAccessVersion(value string) bool {
	digest, err := hex.DecodeString(value)
	return err == nil && len(digest) == sha256.Size && hex.EncodeToString(digest) == value
}

func validRoleChoice(choice access.RoleChoice) bool {
	if choice.CustomRoleID != "" {
		if choice.Role != "" || !canonicalid.Valid(choice.CustomRoleID) {
			return false
		}
	} else if !authz.ValidRole(choice.Role) {
		return false
	}
	scope := choice.Scope
	if scope.Kind == "fleet" {
		return scope.DeviceGroupIDs == nil
	}
	if scope.Kind != "groups" || scope.DeviceGroupIDs == nil || slices.Contains(authz.AdministrativePresets(), choice.Role) {
		return false
	}
	seen := make(map[string]bool, len(scope.DeviceGroupIDs))
	for _, id := range scope.DeviceGroupIDs {
		if !canonicalid.Valid(id) || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

func validAssignmentSet(body access.AssignmentSet) bool {
	if !validAccessVersion(body.ExpectedVersion) || len(body.Assignments) == 0 {
		return false
	}
	seen := make(map[string]bool, len(body.Assignments))
	for _, choice := range body.Assignments {
		// Canonical UUIDs and preset names have disjoint vocabularies.
		key := choice.CustomRoleID
		if key == "" {
			key = string(choice.Role)
		}
		if !validRoleChoice(choice) || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

func (routes accessLifecycleRoutes) setAssignments(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "userId")
	var body access.AssignmentSet
	if !canonicalid.Valid(id) || !routes.browser.validSchemaRequest(r) || !decodeAccessRequest(r, &body, int64(browserauth.BrowserAuthOuterIngressBytes)) || !validAssignmentSet(body) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	projection, err := routes.service.SetAssignments(r.Context(), session, id, body)
	if err != nil {
		routes.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, projection)
}

func (routes accessLifecycleRoutes) changeLifecycle(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "userId")
	var body struct {
		Action string `json:"action"`
	}
	if !canonicalid.Valid(id) || !routes.browser.validSchemaRequest(r) || !decodeAccessRequest(r, &body, int64(browserauth.BrowserAuthOuterIngressBytes)) || (body.Action != "disable" && body.Action != "reinstate" && body.Action != "remove") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	if err := routes.service.ChangeLifecycle(r.Context(), session, id, body.Action); err != nil {
		routes.failure(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (routes accessLifecycleRoutes) preassign(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		Subject string `json:"subject"`
		Email   string `json:"email"`
		access.RoleChoice
	}
	if !routes.browser.validSchemaRequest(request) || !decodeAccessRequest(request, &body, 4096) || !validRoleChoice(body.RoleChoice) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	assignment := access.PreassignRequest{Subject: body.Subject, Email: body.Email, Role: body.Role, CustomRoleID: body.CustomRoleID, Scope: body.Scope}
	if !access.ValidPreassignRequest(assignment) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.service.Preassign(request.Context(), session, assignment)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	status := http.StatusOK
	if result.Created {
		status = http.StatusCreated
	}
	var role, customRoleID any
	if result.CustomRoleID != "" {
		customRoleID = result.CustomRoleID
	} else {
		role = string(result.Role)
	}
	writeNoStoreJSON(writer, status, map[string]any{"userId": result.UserID, "role": role, "customRoleId": customRoleID, "roleSource": access.RoleSourceLocal})
}

func (routes accessLifecycleRoutes) setDisplayName(writer http.ResponseWriter, request *http.Request) {
	if !routes.browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.Body == nil || !canonicalid.Valid(chi.URLParam(request, "userId")) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, 1025))
	var body struct {
		DisplayName *string `json:"displayName"`
	}
	var fields map[string]json.RawMessage
	if err != nil || len(raw) > 1024 || strictjson.Unmarshal(raw, &body, strictjson.RejectUnknownMembers(true)) != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 1 || fields["displayName"] == nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	service := routes.service.(interface {
		SetNativeDisplayName(context.Context, auth.Session, string, *string) error
	})
	if err := service.SetNativeDisplayName(request.Context(), session, chi.URLParam(request, "userId"), body.DisplayName); err != nil {
		routes.failure(writer, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (routes accessLifecycleRoutes) failure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, access.ErrInvalidInput):
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, access.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, access.ErrConflict):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "access-lifecycle-conflict"})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
