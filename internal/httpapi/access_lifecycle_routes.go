package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	strictjson "encoding/json/v2"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type AccessLifecycleService interface {
	Mutate(context.Context, auth.Session, string, access.Action, authz.Role) error
}

type AccessLifecycleRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        AccessLifecycleService
	CustomRoles    CustomRoleService
	ExpectedOrigin string
	// oidcOnly, set by NewRouter, leaves out the native display-name editor:
	// the identity provider supplies the name of everyone who signs in.
	oidcOnly bool
}

// MountAccessLifecycleRoutes is intentionally called only by the root-owned
// router integration pass.
func MountAccessLifecycleRoutes(router chi.Router, config *AccessLifecycleRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("complete access lifecycle route dependencies are required")
	}
	routes := accessLifecycleRoutes{
		browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin},
		service: config.Service,
	}
	router.Method(http.MethodPatch, "/api/v1/access/users/{userId}", agentOperation{authz.AccessMutate, routes.mutate})
	if config.CustomRoles != nil {
		customRoleRoutes{browser: routes.browser, service: config.CustomRoles}.mount(router)
	}
	if _, ok := config.Service.(interface {
		Preassign(context.Context, auth.Session, access.PreassignRequest) (access.PreassignResult, error)
	}); ok {
		// An Owner-issued agent credential preassigns with its issuer's
		// authority (owner ruling 2026-12-10, #3336).
		router.Method(http.MethodPost, "/api/v1/access/users", agentOperation{authz.AccessMutate, routes.preassign})
	}
	if _, ok := config.Service.(interface {
		SetNativeDisplayName(context.Context, auth.Session, string, *string) error
	}); ok && !config.oidcOnly {
		router.Put("/api/v1/access/users/{userId}/display-name", routes.setDisplayName)
	}
	if _, ok := config.Service.(deviceGroupScopeService); ok {
		router.Method(http.MethodPut, "/api/v1/access/users/{userId}/device-group-scope", agentOperation{authz.AccessMutate, routes.setDeviceGroupScope})
	}
	if planService, ok := config.Service.(upgradePlanService); ok {
		upgradePlanRoutes{browser: routes.browser, service: planService}.mount(router)
	}
	return nil
}

type accessLifecycleRoutes struct {
	browser ownerEnrollmentRoutes
	service AccessLifecycleService
}

func (routes accessLifecycleRoutes) mutate(writer http.ResponseWriter, request *http.Request) {
	if !routes.browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.Body == nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	userID := chi.URLParam(request, "userId")
	if !canonicalUUID(userID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(browserauth.BrowserAuthOuterIngressBytes)+1))
	if err != nil || uint64(len(raw)) > browserauth.BrowserAuthOuterIngressBytes {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body struct {
		Action       access.Action `json:"action"`
		Role         authz.Role    `json:"role"`
		CustomRoleID string        `json:"customRoleId"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	customRoles, servesCustomRoles := routes.service.(accessCustomRoleChanger)
	if body.CustomRoleID != "" || validCustomRoleChangeBody(raw) {
		if !servesCustomRoles || body.Action != access.ChangeRole || !canonicalUUID(body.CustomRoleID) || !validCustomRoleChangeBody(raw) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		session, ok := routes.browser.authorizeRequest(writer, request)
		if !ok {
			return
		}
		if err := customRoles.ChangeToCustomRole(request.Context(), session, userID, body.CustomRoleID); err != nil {
			routes.failure(writer, err)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
		return
	}
	if !validLifecycleBody(raw, body.Action, body.Role) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if err := routes.service.Mutate(request.Context(), session, userID, body.Action, body.Role); err != nil {
		routes.failure(writer, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

// preassign accepts one exact subject or one email and one role: Admin,
// Operator or Auditor for an elevated Owner, Operator or Auditor for an
// elevated Admin, a custom role within the caller's grants for either, or any
// of those for an Owner's agent credential. The server chooses the provider namespace.
func (routes accessLifecycleRoutes) preassign(writer http.ResponseWriter, request *http.Request) {
	if !routes.browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.Body == nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, 4097))
	if err != nil || len(raw) > 4096 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body struct {
		Subject      string     `json:"subject"`
		Email        string     `json:"email"`
		Role         authz.Role `json:"role"`
		CustomRoleID string     `json:"customRoleId"`
	}
	var fields map[string]json.RawMessage
	if strictjson.Unmarshal(raw, &body, strictjson.RejectUnknownMembers(true)) != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 2 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	assignment := access.PreassignRequest{Subject: body.Subject, Email: body.Email, Role: body.Role, CustomRoleID: body.CustomRoleID}
	if !access.ValidPreassignRequest(assignment) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	service := routes.service.(interface {
		Preassign(context.Context, auth.Session, access.PreassignRequest) (access.PreassignResult, error)
	})
	result, err := service.Preassign(request.Context(), session, assignment)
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
	if !routes.browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.Body == nil || !canonicalUUID(chi.URLParam(request, "userId")) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, 1025))
	if err != nil || len(raw) > 1024 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body struct {
		DisplayName *string `json:"displayName"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var fields map[string]json.RawMessage
	if decoder.Decode(&body) != nil || decoder.Decode(&struct{}{}) != io.EOF || json.Unmarshal(raw, &fields) != nil || len(fields) != 1 || fields["displayName"] == nil {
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

// accessCustomRoleChanger gives an existing person a custom role. The access
// service implements it; a service without it serves preset changes only.
type accessCustomRoleChanger interface {
	ChangeToCustomRole(context.Context, auth.Session, string, string) error
}

// validCustomRoleChangeBody is exactly an action and a custom role ID.
func validCustomRoleChangeBody(raw []byte) bool {
	var fields map[string]json.RawMessage
	return json.Unmarshal(raw, &fields) == nil && len(fields) == 2 && fields["action"] != nil && fields["customRoleId"] != nil
}

// deviceGroupScopeService is access.Service.SetDeviceGroupScope (#2927).
type deviceGroupScopeService interface {
	SetDeviceGroupScope(context.Context, auth.Session, string, []string) error
}

// setDeviceGroupScope accepts exactly one member, deviceGroupIds: one or more
// group ids, or null for fleet-wide.
func (routes accessLifecycleRoutes) setDeviceGroupScope(writer http.ResponseWriter, request *http.Request) {
	if !routes.browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.Body == nil || !canonicalUUID(chi.URLParam(request, "userId")) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(browserauth.BrowserAuthOuterIngressBytes)+1))
	if err != nil || uint64(len(raw)) > browserauth.BrowserAuthOuterIngressBytes {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body struct {
		DeviceGroupIDs []string `json:"deviceGroupIds"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var fields map[string]json.RawMessage
	if decoder.Decode(&body) != nil || decoder.Decode(&struct{}{}) != io.EOF || json.Unmarshal(raw, &fields) != nil || len(fields) != 1 || fields["deviceGroupIds"] == nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if err := routes.service.(deviceGroupScopeService).SetDeviceGroupScope(request.Context(), session, chi.URLParam(request, "userId"), body.DeviceGroupIDs); err != nil {
		routes.failure(writer, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func validLifecycleBody(raw []byte, action access.Action, role authz.Role) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return false
	}
	if action == access.ChangeRole {
		return len(fields) == 2 && fields["action"] != nil && fields["role"] != nil && authz.ValidRole(role)
	}
	return len(fields) == 1 && fields["action"] != nil && (action == access.Disable || action == access.Reinstate || action == access.Remove) && role == ""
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

func addAccessLifecycleOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	role := map[string]any{"type": "string", "enum": []string{"owner", "admin", "operator", "auditor"}}
	body := map[string]any{"oneOf": []any{
		closedOpenAPIObject([]string{"action", "role"}, map[string]any{"action": map[string]any{"const": "change-role"}, "role": role}),
		closedOpenAPIObject([]string{"action", "customRoleId"}, map[string]any{"action": map[string]any{"const": "change-role"}, "customRoleId": map[string]any{"type": "string", "format": "uuid"}}),
		closedOpenAPIObject([]string{"action"}, map[string]any{"action": map[string]any{"enum": []string{"disable", "reinstate", "remove"}}}),
	}}
	operation := map[string]any{
		"description": "Change a human account lifecycle state. A change to a custom role needs an elevated Owner or Admin (for a non-Owner, non-Admin target) and a live role whose capabilities they all hold; an Owner's agent credential carries the issuing Owner's authority without browser step-up; a directory-managed person is refused.",
		"security":    []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": []map[string]any{
			{"name": "userId", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}},
			{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
			{"name": "Sec-Fetch-Site", "in": "header", "required": true, "schema": map[string]any{"const": "same-origin"}},
			{"name": "Sec-Fetch-Mode", "in": "header", "required": true, "schema": map[string]any{"const": "cors"}},
			{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string"}},
		},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": body}}},
		"responses": map[string]any{
			"204": map[string]any{"description": "Lifecycle updated"},
			"400": map[string]any{"description": "Invalid request"},
			"401": map[string]any{"description": "Unauthorized"},
			"403": map[string]any{"description": "Forbidden"},
			"409": map[string]any{"description": "Lifecycle conflict"},
			"503": map[string]any{"description": "Unavailable"},
		},
	}
	addOpenAPIErrorSchemas(operation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "access-lifecycle-conflict", "503": "unavailable"})
	paths["/api/v1/access/users/{userId}"] = map[string]any{"patch": operation}
	collection, _ := paths["/api/v1/access/users"].(map[string]any)
	if collection == nil {
		collection = map[string]any{}
		paths["/api/v1/access/users"] = collection
	}
	subject := map[string]any{"type": "string", "minLength": 1, "maxLength": 255}
	email := map[string]any{"type": "string", "format": "email"}
	preset := map[string]any{"type": "string", "enum": []string{"admin", "operator", "auditor"}}
	custom := map[string]any{"type": "string", "format": "uuid"}
	preassignBody := map[string]any{"oneOf": []any{
		closedOpenAPIObject([]string{"subject", "role"}, map[string]any{"subject": subject, "role": preset}),
		closedOpenAPIObject([]string{"subject", "customRoleId"}, map[string]any{"subject": subject, "customRoleId": custom}),
		closedOpenAPIObject([]string{"email", "role"}, map[string]any{"email": email, "role": preset}),
		closedOpenAPIObject([]string{"email", "customRoleId"}, map[string]any{"email": email, "customRoleId": custom}),
	}}
	preassignResult := closedOpenAPIObject([]string{"userId", "role", "customRoleId", "roleSource"}, map[string]any{
		"userId": map[string]any{"type": "string", "format": "uuid"}, "role": map[string]any{"enum": []any{"admin", "operator", "auditor", nil}},
		"customRoleId": map[string]any{"type": []string{"string", "null"}, "format": "uuid"}, "roleSource": map[string]any{"const": "local"},
	})
	jsonResult := func(description string) map[string]any {
		return map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": preassignResult}}}
	}
	preassignOperation := map[string]any{
		"description": "Elevated structural Owner preassigns Admin, Operator, Auditor or a custom role; an elevated Admin preassigns Operator, Auditor or a custom role whose capabilities they all hold, by exact provider subject or email. An agent credential an Owner issued may do either with that Owner's authority, without browser step-up; the user and audit event are linked to the credential use. An email remains pending until the active provider verifies it at sign-in, then only issuer and subject identify the account. Mints no session or secret. An identical live local assignment returns the existing user.",
		"security":    operation["security"], "parameters": operation["parameters"].([]map[string]any)[1:],
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": preassignBody}}},
		"responses": map[string]any{
			"200": jsonResult("Identical live local assignment already existed"),
			"201": jsonResult("User preassigned"),
			"400": map[string]any{"description": "Invalid request"},
			"401": map[string]any{"description": "Unauthorized"},
			"403": map[string]any{"description": "Forbidden or step-up required"},
			"409": map[string]any{"description": "Conflicting, disabled, SCIM-managed, reserved or removed assignment"},
			"503": map[string]any{"description": "Unavailable"},
		},
	}
	addOpenAPIErrorSchemas(preassignOperation, map[string]string{"400": "invalid-request", "401": "unauthorized", "403": "forbidden", "409": "access-lifecycle-conflict", "503": "unavailable"})
	collection["post"] = preassignOperation
	paths["/api/v1/access/users/{userId}/display-name"] = map[string]any{"put": map[string]any{
		"description": "Owner-maintained native account name (null clears; SCIM-managed accounts refused)",
		"security":    operation["security"], "parameters": operation["parameters"],
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"displayName"}, map[string]any{"displayName": map[string]any{"type": []string{"string", "null"}, "maxLength": 200}})}}},
		"responses":   operation["responses"],
	}}
	groupIDs := map[string]any{"type": []string{"array", "null"}, "minItems": 1, "uniqueItems": true, "items": map[string]any{"type": "string", "format": "uuid"}}
	paths["/api/v1/access/users/{userId}/device-group-scope"] = map[string]any{"put": map[string]any{
		"description": "Scope a person's role assignment to device groups, or make it fleet-wide with null. A scoped person sees and acts only on devices that are current members of those groups and reaches no fleet-wide object; an Owner is always fleet-wide. The same authority as a role change, with in-place step-up for browser sessions or an Owner's agent credential without step-up. A new scope revokes the person's API tokens. Unknown groups are a conflict.",
		"security":    operation["security"], "parameters": operation["parameters"],
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": closedOpenAPIObject([]string{"deviceGroupIds"}, map[string]any{"deviceGroupIds": groupIDs})}}},
		"responses":   operation["responses"],
	}}

}
