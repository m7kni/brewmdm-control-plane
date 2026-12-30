package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
)

type SCIMRoutesConfig struct {
	Service        *scim.Service
	Sessions       AuditExportSessions
	ExpectedOrigin string
}

func MountSCIMRoutes(router chi.Router, config *SCIMRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Service == nil || config.Sessions == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("SCIM routes require service, browser sessions, and canonical HTTPS origin")
	}
	routes := scimRoutes{config: *config, history: &scimRequestHistory{}}
	router.Route(scimBasePath, func(api chi.Router) {
		api.Use(routes.observeRequests)
		api.Get("/ServiceProviderConfig", routes.serviceProviderConfig)
		api.Get("/ResourceTypes", routes.resourceTypes)
		api.Get("/Schemas", routes.schemas)
		api.Get("/Users", routes.listUsers)
		api.Get("/Users/{id}", routes.getUser)
		api.Post("/Users", routes.createUser)
		api.Put("/Users/{id}", routes.replaceUser)
		api.Patch("/Users/{id}", routes.patchUser)
		api.Delete("/Users/{id}", routes.deactivateUser)
		api.Get("/Groups", routes.listGroups)
		api.Get("/Groups/{id}", routes.getGroup)
		api.Post("/Groups", routes.createGroup)
		api.Put("/Groups/{id}", routes.replaceGroup)
		api.Patch("/Groups/{id}", routes.patchGroup)
		api.Delete("/Groups/{id}", routes.deleteGroup)
	})
	router.Method(http.MethodGet, "/api/v1/scim/status", agentOperation{authz.IdentityManage, routes.consoleStatus})
	router.Method(http.MethodPost, "/api/v1/scim/group-mappings/preview", agentOperation{authz.IdentityManage, routes.previewMapping})
	router.Post("/api/v1/scim/credentials/rotate", routes.rotateCredential)
	router.Put("/api/v1/scim/group-mappings/{externalGroupId}", routes.setMapping)
	return nil
}

func (routes scimRoutes) serviceProviderConfig(writer http.ResponseWriter, request *http.Request) {
	if _, ok := routes.bearer(writer, request); !ok {
		return
	}
	routes.json(writer, http.StatusOK, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"patch":   map[string]bool{"supported": true}, "bulk": map[string]any{"supported": false},
		"filter": map[string]bool{"supported": true}, "changePassword": map[string]bool{"supported": false},
		"sort": map[string]bool{"supported": false}, "etag": map[string]bool{"supported": false},
	})
}

func (routes scimRoutes) resourceTypes(writer http.ResponseWriter, request *http.Request) {
	if _, ok := routes.bearer(writer, request); !ok {
		return
	}
	routes.json(writer, http.StatusOK, map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"}, "totalResults": 2, "startIndex": 1, "itemsPerPage": 2, "Resources": []map[string]any{
		{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "User", "name": "User", "endpoint": "/Users", "schema": scimCoreUserSchema,
			"schemaExtensions": []map[string]any{{"schema": scimEnterpriseUserSchema, "required": false}}},
		{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": "urn:ietf:params:scim:schemas:core:2.0:Group"},
	}})
}

func (routes scimRoutes) schemas(writer http.ResponseWriter, request *http.Request) {
	if _, ok := routes.bearer(writer, request); !ok {
		return
	}
	routes.list(writer, request, []any{
		map[string]any{"id": scimCoreUserSchema, "name": "User"},
		map[string]any{"id": "urn:ietf:params:scim:schemas:core:2.0:Group", "name": "Group"},
		map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Schema"}, "id": scimEnterpriseUserSchema, "name": "EnterpriseUser",
			"attributes": []map[string]any{{"name": "department", "type": "string", "multiValued": false, "required": false, "caseExact": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none"}}},
	})
}

func (routes scimRoutes) getUser(writer http.ResponseWriter, request *http.Request) {
	if _, ok := routes.bearer(writer, request); !ok {
		return
	}
	user, err := routes.config.Service.GetUser(request.Context(), chi.URLParam(request, "id"))
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	routes.json(writer, http.StatusOK, userResponse(user))
}

func (routes scimRoutes) getGroup(writer http.ResponseWriter, request *http.Request) {
	if _, ok := routes.bearer(writer, request); !ok {
		return
	}
	group, err := routes.config.Service.GetGroup(request.Context(), chi.URLParam(request, "id"))
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	routes.json(writer, http.StatusOK, groupResponse(group))
}

func (routes scimRoutes) listGroups(writer http.ResponseWriter, request *http.Request) {
	if _, ok := routes.bearer(writer, request); !ok {
		return
	}
	attribute, filter := "", strings.TrimSpace(request.URL.Query().Get("filter"))
	if filter != "" {
		var ok bool
		attribute, filter, ok = scimEqFilter(filter, "displayName", "externalId")
		if !ok {
			routes.failure(writer, http.StatusBadRequest, "invalidFilter", "unsupported filter")
			return
		}
	}
	groups, err := routes.config.Service.ListGroups(request.Context(), filter, attribute == "externalId")
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	resources := make([]any, 0, len(groups))
	for _, group := range groups {
		resources = append(resources, groupResponse(group))
	}
	routes.list(writer, request, resources)
}

type scimRoutes struct {
	config  SCIMRoutesConfig
	history *scimRequestHistory
}

const (
	scimCoreUserSchema       = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimEnterpriseUserSchema = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
)

type scimUserDocument struct {
	Schemas     []string `json:"schemas"`
	ExternalID  string   `json:"externalId"`
	UserName    string   `json:"userName"`
	DisplayName *string  `json:"displayName"`
	Active      *bool    `json:"active"`
	Title       *string  `json:"title"`
	Enterprise  struct {
		Department *string `json:"department"`
	} `json:"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"`
}

func (document scimUserDocument) user() scim.User {
	return scim.User{ExternalID: document.ExternalID, UserName: document.UserName, DisplayName: document.DisplayName,
		Active: document.Active != nil && *document.Active, Title: document.Title, Department: document.Enterprise.Department}
}

type scimPatchDocument struct {
	Schemas    []string `json:"schemas"`
	Operations []struct {
		Op    string          `json:"op"`
		Path  string          `json:"path"`
		Value json.RawMessage `json:"value"`
	} `json:"Operations"`
}

type scimGroupDocument struct {
	Schemas     []string `json:"schemas"`
	ExternalID  string   `json:"externalId"`
	DisplayName string   `json:"displayName"`
	Members     []struct {
		Value string `json:"value"`
	} `json:"members"`
}

func (routes scimRoutes) listUsers(writer http.ResponseWriter, request *http.Request) {
	if _, ok := routes.bearer(writer, request); !ok {
		return
	}
	attribute, filter := "", strings.TrimSpace(request.URL.Query().Get("filter"))
	if filter != "" {
		var ok bool
		attribute, filter, ok = scimEqFilter(filter, "userName", "externalId")
		if !ok {
			routes.failure(writer, http.StatusBadRequest, "invalidFilter", "unsupported filter")
			return
		}
	}
	users, err := routes.config.Service.ListUsers(request.Context(), filter, attribute == "externalId")
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	resources := make([]any, 0, len(users))
	for _, user := range users {
		resources = append(resources, userResponse(user))
	}
	routes.list(writer, request, resources)
}

func (routes scimRoutes) createUser(writer http.ResponseWriter, request *http.Request) {
	actor, ok := routes.bearer(writer, request)
	if !ok {
		return
	}
	document, ok := decodeSCIMUser(writer, request)
	if !ok {
		return
	}
	if !hasSCIMSchema(document.Schemas, scimCoreUserSchema) {
		routes.failure(writer, http.StatusBadRequest, "invalidSyntax", "unsupported schemas")
		return
	}
	if document.Active != nil && !*document.Active {
		routes.failure(writer, http.StatusBadRequest, "invalidValue", "new users must be active")
		return
	}
	// A new user is created active either way. Only an explicit active:true
	// reinstates one that already exists.
	user, err := routes.config.Service.UpsertUser(request.Context(), actor, document.user())
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	routes.json(writer, http.StatusCreated, userResponse(user))
}

func (routes scimRoutes) replaceUser(writer http.ResponseWriter, request *http.Request) {
	actor, ok := routes.bearer(writer, request)
	if !ok {
		return
	}
	document, ok := decodeSCIMUser(writer, request)
	if !ok {
		return
	}
	if !hasSCIMSchema(document.Schemas, scimCoreUserSchema) {
		routes.failure(writer, http.StatusBadRequest, "invalidSyntax", "unsupported schemas")
		return
	}
	if document.Active != nil && !*document.Active {
		if err := routes.config.Service.DeactivateUser(request.Context(), actor, chi.URLParam(request, "id")); err != nil {
			routes.serviceFailure(writer, err)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
		return
	}
	existing, err := routes.config.Service.GetUser(request.Context(), chi.URLParam(request, "id"))
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	if document.ExternalID != existing.ExternalID {
		routes.failure(writer, http.StatusBadRequest, "mutability", "externalId is immutable")
		return
	}
	user, err := routes.config.Service.UpsertUser(request.Context(), actor, document.user())
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	routes.json(writer, http.StatusOK, userResponse(user))
}

func (routes scimRoutes) patchUser(writer http.ResponseWriter, request *http.Request) {
	actor, ok := routes.bearer(writer, request)
	if !ok {
		return
	}
	document, ok := decodeSCIM[scimPatchDocument](writer, request)
	if !ok || !exactSCIMSchemas(document.Schemas, "urn:ietf:params:scim:api:messages:2.0:PatchOp") || len(document.Operations) == 0 {
		routes.failure(writer, http.StatusBadRequest, "invalidSyntax", "invalid patch")
		return
	}
	existing, err := routes.config.Service.GetUser(request.Context(), chi.URLParam(request, "id"))
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	// nil until an operation names active: a patch of anything else neither
	// deactivates nor reinstates the user.
	var active *bool
	input := scim.User{ExternalID: existing.ExternalID, UserName: existing.UserName, DisplayName: existing.DisplayName}
	var facts scim.UserAttributeChanges
	displayNamePatched := false
	for _, operation := range document.Operations {
		op := strings.ToLower(operation.Op)
		if attribute := scimDirectoryPatchPath(operation.Path, &input, &facts); attribute != nil {
			switch op {
			case "remove":
				*attribute = nil
			case "add", "replace":
				if json.Unmarshal(operation.Value, attribute) != nil {
					routes.failure(writer, http.StatusBadRequest, "invalidValue", "invalid directory attribute")
					return
				}
			default:
				routes.failure(writer, http.StatusBadRequest, "invalidValue", "unsupported patch operation")
				return
			}
			continue
		}
		if op != "replace" {
			routes.failure(writer, http.StatusBadRequest, "invalidValue", "unsupported patch operation")
			return
		}
		switch operation.Path {
		case "active":
			value, valid := scimBool(operation.Value)
			if !valid {
				routes.failure(writer, http.StatusBadRequest, "invalidValue", "active must be boolean")
				return
			}
			active = &value
		case "displayName":
			displayNamePatched = true
			if json.Unmarshal(operation.Value, &input.DisplayName) != nil {
				routes.failure(writer, http.StatusBadRequest, "invalidValue", "invalid displayName")
				return
			}
		case "userName":
			if json.Unmarshal(operation.Value, &input.UserName) != nil || strings.TrimSpace(input.UserName) == "" {
				routes.failure(writer, http.StatusBadRequest, "invalidValue", "userName must be non-empty")
				return
			}
		case "externalId":
			routes.failure(writer, http.StatusBadRequest, "mutability", "externalId is immutable")
			return
		default:
			routes.failure(writer, http.StatusBadRequest, "invalidValue", "unsupported patch path")
			return
		}
	}
	if active != nil && !*active {
		if displayNamePatched || facts.Title || facts.Department {
			routes.failure(writer, http.StatusBadRequest, "invalidValue", "profile attributes cannot change during deactivation")
			return
		}
		if err := routes.config.Service.DeactivateUser(request.Context(), actor, existing.ID); err != nil {
			routes.serviceFailure(writer, err)
			return
		}
		user, err := routes.config.Service.GetUser(request.Context(), existing.ID)
		if err != nil {
			routes.serviceFailure(writer, err)
			return
		}
		routes.json(writer, http.StatusOK, userResponse(user))
		return
	}
	input.Active = active != nil
	user, err := routes.config.Service.PatchUser(request.Context(), actor, input, facts)
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	routes.json(writer, http.StatusOK, userResponse(user))
}

func scimDirectoryPatchPath(path string, user *scim.User, facts *scim.UserAttributeChanges) **string {
	switch {
	case strings.EqualFold(path, "title"), strings.EqualFold(path, scimCoreUserSchema+":title"):
		facts.Title = true
		return &user.Title
	case strings.EqualFold(path, scimEnterpriseUserSchema+":department"):
		facts.Department = true
		return &user.Department
	default:
		return nil
	}
}

func (routes scimRoutes) deactivateUser(writer http.ResponseWriter, request *http.Request) {
	actor, ok := routes.bearer(writer, request)
	if !ok {
		return
	}
	if err := routes.config.Service.DeactivateUser(request.Context(), actor, chi.URLParam(request, "id")); err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func (routes scimRoutes) createGroup(writer http.ResponseWriter, request *http.Request) {
	routes.group(writer, request, http.StatusCreated, "")
}
func (routes scimRoutes) replaceGroup(writer http.ResponseWriter, request *http.Request) {
	routes.group(writer, request, http.StatusOK, chi.URLParam(request, "id"))
}
func (routes scimRoutes) patchGroup(writer http.ResponseWriter, request *http.Request) {
	actor, ok := routes.bearer(writer, request)
	if !ok {
		return
	}
	document, ok := decodeSCIM[scimPatchDocument](writer, request)
	if !ok || !exactSCIMSchemas(document.Schemas, "urn:ietf:params:scim:api:messages:2.0:PatchOp") || len(document.Operations) == 0 {
		routes.failure(writer, http.StatusBadRequest, "invalidSyntax", "invalid patch")
		return
	}
	group, err := routes.config.Service.PatchGroup(request.Context(), actor, chi.URLParam(request, "id"), document.editMembers)
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	routes.json(writer, http.StatusOK, groupResponse(group))
}

var (
	errSCIMMemberValues = errors.New("members must contain SCIM user ids")
	errSCIMGroupPath    = errors.New("unsupported patch path")
)

func (document scimPatchDocument) editMembers(current []string) ([]string, error) {
	members := map[string]struct{}{}
	for _, member := range current {
		members[member] = struct{}{}
	}
	for _, operation := range document.Operations {
		op := strings.ToLower(operation.Op)
		if operation.Path == "members" && (op == "add" || op == "replace" || op == "remove") {
			values, valid := scimMemberValues(operation.Value)
			if !valid {
				return nil, errSCIMMemberValues
			}
			if op == "replace" {
				members = map[string]struct{}{}
			}
			for _, value := range values {
				if op == "remove" {
					delete(members, value)
				} else {
					members[value] = struct{}{}
				}
			}
			continue
		}
		if op == "remove" {
			if member, valid := scimMemberPath(operation.Path); valid {
				delete(members, member)
				continue
			}
		}
		return nil, errSCIMGroupPath
	}
	values := make([]string, 0, len(members))
	for value := range members {
		values = append(values, value)
	}
	return values, nil
}

func (routes scimRoutes) group(writer http.ResponseWriter, request *http.Request, status int, pathID string) {
	actor, ok := routes.bearer(writer, request)
	if !ok {
		return
	}
	document, ok := decodeSCIM[scimGroupDocument](writer, request)
	if !ok {
		return
	}
	if !exactSCIMSchemas(document.Schemas, "urn:ietf:params:scim:schemas:core:2.0:Group") {
		routes.failure(writer, http.StatusBadRequest, "invalidSyntax", "unsupported schemas")
		return
	}
	id := pathID
	if id == "" {
		id = document.ExternalID
	}
	if id == "" || pathID != "" && document.ExternalID != "" && document.ExternalID != pathID {
		routes.failure(writer, http.StatusBadRequest, "invalidValue", "group identifier mismatch")
		return
	}
	members := make([]string, 0, len(document.Members))
	for _, member := range document.Members {
		members = append(members, member.Value)
	}
	group, err := routes.config.Service.ReplaceGroup(request.Context(), actor, scim.Group{ID: id, DisplayName: document.DisplayName, Members: members})
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	routes.json(writer, status, groupResponse(group))
}
func (routes scimRoutes) deleteGroup(writer http.ResponseWriter, request *http.Request) {
	actor, ok := routes.bearer(writer, request)
	if !ok {
		return
	}
	if err := routes.config.Service.DeleteGroup(request.Context(), actor, chi.URLParam(request, "id")); err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func (routes scimRoutes) rotateCredential(writer http.ResponseWriter, request *http.Request) {
	session, ok := routes.browser(writer, request)
	if !ok {
		return
	}
	if !emptyBody(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	token, err := routes.config.Service.RotateBearer(request.Context(), session)
	if errors.Is(err, scim.ErrForbidden) {
		writeFailure(writer, FailureSet{Authorization: err})
		return
	}
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	writeNoStoreJSON(writer, http.StatusCreated, map[string]any{"token": token, "notice": "This bearer token is shown once. Store it now."})
}
func (routes scimRoutes) mappingActor(writer http.ResponseWriter, request *http.Request) (auth.Session, bool) {
	if !ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) ||
		!ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") ||
		!ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	session, err := routes.config.Sessions.AuthorizeReportRequest(request, authz.IdentityManage)
	if err != nil {
		writeSessionFailure(writer, err)
		return auth.Session{}, false
	}
	return session, true
}

func (routes scimRoutes) setMapping(writer http.ResponseWriter, request *http.Request) {
	session, ok := routes.mappingActor(writer, request)
	if !ok {
		return
	}
	var body struct {
		access.RoleChoice
		ExpectedVersion string `json:"expectedVersion"`
	}
	if !decodeAccessRequest(request, &body, 4096) || !validAccessVersion(body.ExpectedVersion) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	choice, ok := mappingChoice(body.RoleChoice)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	groupID := chi.URLParam(request, "externalGroupId")
	// Chi routes on RawPath when present, so an encoded slash stays in this
	// one segment. Decode it once to recover the directory's exact identifier.
	if request.URL.RawPath != "" {
		var err error
		groupID, err = url.PathUnescape(groupID)
		if err != nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
	}
	if err := routes.config.Service.SetGroupMapping(request.Context(), session, groupID, choice, body.ExpectedVersion); err != nil {
		writeFailure(writer, scimMappingFailure(err))
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func scimMappingFailure(err error) FailureSet {
	switch {
	case errors.Is(err, scim.ErrForbidden):
		return FailureSet{Authorization: err}
	case errors.Is(err, scim.ErrInvalidRole), errors.Is(err, scim.ErrInvalidRequest):
		return FailureSet{Schema: errInvalidRequest}
	case errors.Is(err, scim.ErrLastOwner), errors.Is(err, scim.ErrConflict):
		return FailureSet{State: err}
	case errors.Is(err, scim.ErrNotFound):
		return FailureSet{Resource: err}
	default:
		return FailureSet{Dependency: err}
	}
}

func (routes scimRoutes) bearer(writer http.ResponseWriter, request *http.Request) (scim.Actor, bool) {
	values := request.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
		routes.failure(writer, http.StatusUnauthorized, "", "unauthorized")
		return scim.Actor{}, false
	}
	actor, ok := routes.config.Service.VerifyBearer(request.Context(), strings.TrimPrefix(values[0], "Bearer "))
	if !ok {
		routes.failure(writer, http.StatusUnauthorized, "", "unauthorized")
		return scim.Actor{}, false
	}
	if observation, ok := request.Context().Value(scimRequestObservationKey{}).(*scimRequestObservation); ok {
		observation.connectionID = actor.ConnectionID
	}
	return actor, true
}
func (routes scimRoutes) browser(writer http.ResponseWriter, request *http.Request) (auth.Session, bool) {
	if !exactSingletonHeader(request, "Origin", routes.config.ExpectedOrigin) || !exactSingletonHeader(request, "Sec-Fetch-Site", "same-origin") || !exactSingletonHeader(request, "Sec-Fetch-Mode", "cors") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	session, err := routes.config.Sessions.AuthorizeReportRequest(request, authz.IdentityManage)
	if err != nil {
		writeSessionFailure(writer, err)
		return auth.Session{}, false
	}
	return session, true
}

func decodeSCIM[T any](writer http.ResponseWriter, request *http.Request) (T, bool) {
	var zero T
	if !exactSingletonHeader(request, "Content-Type", "application/scim+json") {
		scimFailure(writer, http.StatusBadRequest, "invalidSyntax", "content type must be application/scim+json")
		return zero, false
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, 64<<10+1))
	if err != nil || len(raw) > 64<<10 {
		scimFailure(writer, http.StatusBadRequest, "tooLarge", "request is too large")
		return zero, false
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	var value T
	if decoder.Decode(&value) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		scimFailure(writer, http.StatusBadRequest, "invalidSyntax", "invalid SCIM document")
		return zero, false
	}
	return value, true
}

func decodeSCIMUser(writer http.ResponseWriter, request *http.Request) (scimUserDocument, bool) {
	var zero scimUserDocument
	if !exactSingletonHeader(request, "Content-Type", "application/scim+json") {
		scimFailure(writer, http.StatusBadRequest, "invalidSyntax", "content type must be application/scim+json")
		return zero, false
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, 64<<10+1))
	if err != nil || len(raw) > 64<<10 {
		scimFailure(writer, http.StatusBadRequest, "tooLarge", "request is too large")
		return zero, false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		scimFailure(writer, http.StatusBadRequest, "invalidSyntax", "invalid SCIM document")
		return zero, false
	}
	if _, forbidden := fields["roles"]; forbidden {
		scimFailure(writer, http.StatusBadRequest, "invalidSyntax", "role fields are not provisionable")
		return zero, false
	}
	var document scimUserDocument
	if json.Unmarshal(raw, &document) != nil {
		scimFailure(writer, http.StatusBadRequest, "invalidSyntax", "invalid SCIM document")
		return zero, false
	}
	return document, true
}

func hasSCIMSchema(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func scimEqFilter(filter string, attributes ...string) (string, string, bool) {
	for _, attribute := range attributes {
		if value, ok := exactSCIMEqFilter(filter, attribute); ok {
			return attribute, value, true
		}
	}
	return "", "", false
}

func (routes scimRoutes) list(writer http.ResponseWriter, request *http.Request, resources []any) {
	start, count, ok := scimPage(request)
	if !ok {
		routes.failure(writer, http.StatusBadRequest, "invalidValue", "invalid pagination")
		return
	}
	total := len(resources)
	begin := start - 1
	if begin > total {
		begin = total
	}
	end := total
	if count > 0 && count < end-begin {
		end = begin + count
	}
	routes.json(writer, http.StatusOK, map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:ListResponse"}, "totalResults": total, "startIndex": start, "itemsPerPage": end - begin, "Resources": resources[begin:end]})
}

func scimPage(request *http.Request) (int, int, bool) {
	start, count := 1, 0
	for _, parameter := range []struct {
		name   string
		target *int
	}{{"startIndex", &start}, {"count", &count}} {
		value := request.URL.Query().Get(parameter.name)
		if value == "" {
			continue
		}
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 {
			return 0, 0, false
		}
		*parameter.target = parsed
	}
	return start, count, true
}

func scimBool(raw json.RawMessage) (bool, bool) {
	var value bool
	if json.Unmarshal(raw, &value) == nil {
		return value, true
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		switch strings.ToLower(text) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	}
	return false, false
}

func scimMemberValues(raw json.RawMessage) ([]string, bool) {
	var values []struct {
		Value string `json:"value"`
	}
	if json.Unmarshal(raw, &values) != nil {
		return nil, false
	}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value.Value == "" {
			return nil, false
		}
		result = append(result, value.Value)
	}
	return result, true
}

func scimMemberPath(path string) (string, bool) {
	prefix, suffix := `members[value eq "`, `"]`
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return "", false
	}
	value := strings.TrimSuffix(strings.TrimPrefix(path, prefix), suffix)
	return value, value != "" && !strings.Contains(value, `"`)
}
func exactSCIMSchemas(values []string, expected string) bool {
	return len(values) == 1 && values[0] == expected
}
func exactSCIMEqFilter(filter, attribute string) (string, bool) {
	prefix := attribute + ` eq "`
	if !strings.HasPrefix(filter, prefix) || !strings.HasSuffix(filter, `"`) {
		return "", false
	}
	value := strings.TrimSuffix(strings.TrimPrefix(filter, prefix), `"`)
	return value, value != "" && !strings.Contains(value, `"`)
}
func userResponse(user scim.User) map[string]any {
	schemas := []string{scimCoreUserSchema}
	response := map[string]any{"id": user.ID, "externalId": user.ExternalID, "userName": user.UserName, "displayName": user.DisplayName, "active": user.Active}
	if user.Title != nil {
		response["title"] = *user.Title
	}
	if user.Department != nil {
		schemas = append(schemas, scimEnterpriseUserSchema)
		response[scimEnterpriseUserSchema] = map[string]string{"department": *user.Department}
	}
	response["schemas"] = schemas
	return response
}
func groupResponse(group scim.Group) map[string]any {
	members := make([]map[string]string, 0, len(group.Members))
	for _, id := range group.Members {
		members = append(members, map[string]string{"value": id})
	}
	return map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Group"}, "id": group.ID, "externalId": group.ID, "displayName": group.DisplayName, "members": members}
}
func (routes scimRoutes) serviceFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, scim.ErrForbidden):
		// The bearer was retired, or its namespace replaced, after it was verified.
		routes.failure(writer, http.StatusUnauthorized, "", "unauthorized")
	case errors.Is(err, scim.ErrNotFound):
		routes.failure(writer, http.StatusNotFound, "", "not found")
	case errors.Is(err, errSCIMMemberValues):
		routes.failure(writer, http.StatusBadRequest, "invalidValue", errSCIMMemberValues.Error())
	case errors.Is(err, errSCIMGroupPath):
		routes.failure(writer, http.StatusBadRequest, "invalidValue", errSCIMGroupPath.Error())
	case errors.Is(err, scim.ErrInvalidRequest), errors.Is(err, scim.ErrInvalidRole):
		routes.failure(writer, http.StatusBadRequest, "invalidValue", "invalid value")
	case errors.Is(err, scim.ErrLastOwner):
		routes.failure(writer, http.StatusConflict, "mutability", "owner identities cannot be provisioned")
	case errors.Is(err, scim.ErrConflict):
		routes.failure(writer, http.StatusConflict, "uniqueness", "identity is reserved, removed or locally disabled")
	default:
		routes.failure(writer, http.StatusServiceUnavailable, "", "service unavailable")
	}
}
func (routes scimRoutes) failure(writer http.ResponseWriter, status int, scimType, detail string) {
	scimFailure(writer, status, scimType, detail)
}
func scimFailure(writer http.ResponseWriter, status int, scimType, detail string) {
	body := map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:Error"}, "status": strconv.Itoa(status), "detail": detail}
	if scimType != "" {
		body["scimType"] = scimType
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/scim+json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(body)
}
func (routes scimRoutes) json(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/scim+json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}
