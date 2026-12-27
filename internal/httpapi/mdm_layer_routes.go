package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/platform"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

type MDMLayerAuthoringService interface {
	Create(context.Context, auth.Session, layercompose.AssignmentInput, string) (layercompose.AssignmentRevision, error)
	CreateStandingDeclaration(context.Context, auth.Session, layercompose.StandingDeclarationInput, string) (layercompose.AssignmentRevision, error)
	PreviewGroupProfile(context.Context, auth.Session, uuid.UUID, uuid.UUID) (layercompose.GroupProfilePreview, error)
	PreviewStandingMobile(context.Context, auth.Session, uuid.UUID, []uuid.UUID) (layercompose.StandingMobilePreview, error)
	Revise(context.Context, auth.Session, uuid.UUID, layercompose.RevisionInput, string) (layercompose.AssignmentRevision, error)
	Read(context.Context, auth.Session, uuid.UUID) (layercompose.AssignmentDetail, error)
	ListMembers(context.Context, auth.Session, uuid.UUID, string, uint64) (layercompose.MemberPage, error)
	ListGroupAssignments(context.Context, auth.Session, string, uint64) (layercompose.GroupAssignmentPage, error)
	ReadGroupAssignment(context.Context, auth.Session, uuid.UUID) (layercompose.GroupAssignmentPage, error)
	SetGroupPriority(context.Context, auth.Session, uuid.UUID, int, string) (layercompose.PriorityRevision, error)
	SetGroupPriorityAt(context.Context, auth.Session, uuid.UUID, int, int64, string) (layercompose.PriorityRevision, error)
	ReadGroupPriority(context.Context, auth.Session, uuid.UUID) (layercompose.GroupPriority, error)
	RestoreGroupPriority(context.Context, auth.Session, uuid.UUID, int, string) (layercompose.PriorityRevision, error)
}

type MDMLayerCorrelationService interface {
	LinkSuggestions(context.Context, auth.Session, deviceread.LinkSuggestionQuery) (deviceread.LinkSuggestionPage, error)
	ResolveReviewedCorrelation(context.Context, auth.Session, string, *uuid.UUID, *uuid.UUID, string) (deviceread.Correlation, error)
}
type MDMLayerControlService interface {
	SetPaused(context.Context, auth.Session, bool, string, string) (layercompose.Control, error)
	GetControl(context.Context, auth.Session) (layercompose.Control, error)
}
type MDMLayerRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Authoring      MDMLayerAuthoringService
	Correlation    MDMLayerCorrelationService
	Control        MDMLayerControlService
	ExpectedOrigin string
	UploadBytes    uint64
	// PageItems bounds the group assignment member read; it comes from the
	// admin API limits file. Zero leaves that read refusing.
	PageItems uint64
}

func MountMDMLayerRoutes(router chi.Router, config MDMLayerRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Authoring == nil || config.Correlation == nil || config.Control == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.UploadBytes == 0 || config.UploadBytes > 16<<20 {
		return errors.New("complete MDM layer route dependencies required")
	}
	if _, err := adminapi.CohortLimitsV1(); err != nil {
		return err
	}
	routes := mdmLayerRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodPost, "/api/v1/mdm/layer-assignments", agentOperation{authz.OperationsCreate, routes.create})
	router.Method(http.MethodPost, "/api/v1/mdm/layer-assignments/group-preview", agentOperation{authz.OperationsCreate, routes.previewGroupProfile})
	router.Method(http.MethodPost, "/api/v1/mdm/layer-assignments/mobile-preview", agentOperation{authz.OperationsCreate, routes.previewStandingMobile})
	router.Method(http.MethodGet, "/api/v1/mdm/layer-assignments", agentOperation{authz.OperationsRead, routes.listGroupAssignments})
	router.Method(http.MethodPost, "/api/v1/mdm/layer-assignments/{assignmentId}/revisions", agentOperation{authz.OperationsCreate, routes.revise})
	router.Method(http.MethodGet, "/api/v1/mdm/layer-assignments/{assignmentId}", agentOperation{authz.OperationsRead, routes.read})
	router.Method(http.MethodGet, "/api/v1/mdm/layer-assignments/{assignmentId}/members", agentOperation{authz.OperationsRead, routes.members})
	router.Method(http.MethodGet, "/api/v1/mdm/device-groups/{groupId}/layer-priority", agentOperation{authz.OperationsRead, routes.readPriority})
	router.Method(http.MethodPut, "/api/v1/mdm/device-groups/{groupId}/layer-priority", agentOperation{authz.OperationsCreate, routes.priority})
	router.Method(http.MethodPost, mdmLayerPriorityBackupRestorePath, agentOperation{authz.OperationsCreate, routes.restorePriorityBackup})
	router.Method(http.MethodGet, "/api/v1/mdm/device-correlations/suggestions", agentOperation{authz.DeviceGroupsManage, routes.suggestions})
	router.Method(http.MethodPost, "/api/v1/mdm/device-correlations/{deviceChannelId}/resolutions", agentOperation{authz.DeviceGroupsManage, routes.resolve})
	router.Method(http.MethodPut, "/api/v1/mdm/layering/composer", agentOperation{authz.OperationsCreate, routes.setControl})
	router.Method(http.MethodGet, "/api/v1/mdm/layering/composer", agentOperation{authz.OperationsRead, routes.getControl})
	return nil
}

type mdmLayerRoutes struct {
	config  MDMLayerRoutesConfig
	browser ownerEnrollmentRoutes
}

var layerSelectorSchema = strictObject{fields: map[string]strictRule{"kind": {kind: strictString}, "enrolmentId": {kind: strictString}, "groupId": {kind: strictString}, "platform": {kind: strictString}, "excludeGroupIds": {kind: strictStringArray}}, required: required("kind")}
var layerGroupPreviewSchema = strictObject{fields: map[string]strictRule{"libraryProfileId": {kind: strictString}, "groupId": {kind: strictString}}, required: required("libraryProfileId", "groupId")}
var layerMobilePreviewSchema = strictObject{fields: map[string]strictRule{"libraryProfileId": {kind: strictString}, "excludeGroupIds": {kind: strictStringArray}}, required: required("libraryProfileId")}
var layerProfileSchema = strictObject{fields: map[string]strictRule{"rawBase64": {kind: strictString}, "pppcDocumentId": {kind: strictString}}}
var layerClaimSchema = strictObject{fields: map[string]strictRule{"profile": {kind: strictObjectKind, object: layerProfileSchema}, "absentKeys": {kind: strictStringArray}}}
var layerCreateClaimSchema = strictObject{fields: map[string]strictRule{"profile": {kind: strictObjectKind, object: layerProfileSchema}, "absentKeys": {kind: strictStringArray}, "libraryProfileId": {kind: strictString}, "declarationId": {kind: strictString}}}
var layerCreateSchema = strictObject{fields: map[string]strictRule{"authoringKind": {kind: strictString}, "selector": {kind: strictObjectKind, object: layerSelectorSchema}, "displayName": {kind: strictString}, "claim": {kind: strictObjectKind, object: layerCreateClaimSchema}}, required: required("authoringKind", "selector", "displayName", "claim")}
var layerRevisionClaimSchema = strictObject{fields: map[string]strictRule{"profile": {kind: strictObjectKind, object: layerProfileSchema}, "absentKeys": {kind: strictStringArray}, "libraryProfileId": {kind: strictString}}}
var layerRevisionSchema = strictObject{fields: map[string]strictRule{"state": {kind: strictString}, "claim": {kind: strictObjectKind, object: layerRevisionClaimSchema}, "expectedRevision": {kind: strictNumber}}}
var layerPrioritySchema = strictObject{fields: map[string]strictRule{"priority": {kind: strictNumber}, "expectedPriorityRevision": {kind: strictNumber}}, required: required("priority")}
var layerResolutionSchema = strictObject{fields: map[string]strictRule{"agentDeviceId": {kind: strictNullableString}, "expectedAgentDeviceId": {kind: strictNullableString}}, required: required("agentDeviceId")}
var layerControlSchema = strictObject{fields: map[string]strictRule{"paused": {kind: strictBoolean}, "reason": {kind: strictString}}, required: required("paused")}

func (r mdmLayerRoutes) mutationRequest(request *http.Request) (string, bool) {
	if request == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || headerPresent(request, "Content-Encoding") || !exactSingletonHeader(request, "Content-Type", "application/json") || !ownerTransportHeader(request, "Origin", r.config.ExpectedOrigin) || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") {
		return "", false
	}
	key, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	return key, ok && adminapi.MDMIdempotencyKeyLengthOK(len(key))
}
func (r mdmLayerRoutes) readRequest(request *http.Request) bool {
	return validLayerReadTransport(request) && request.URL.RawQuery == ""
}

func validLayerReadTransport(request *http.Request) bool {
	return request != nil && !request.URL.ForceQuery && emptyBody(request) && !headerPresent(request, "Content-Type") && !headerPresent(request, "Content-Encoding") && !headerPresent(request, "Idempotency-Key") && ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(request, "Sec-Fetch-Mode", "cors")
}
func (r mdmLayerRoutes) create(w http.ResponseWriter, request *http.Request) {
	key, ok := r.mutationRequest(request)
	if !ok {
		layerBadRequest(w)
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	// Only an authenticated request reaches the larger bounded body reader.
	// A raw claim still enforces the decoded upload limit.
	encodedLimit := base64.StdEncoding.EncodedLen(int(r.config.UploadBytes)) // #nosec G115 -- route construction bounds UploadBytes to 16 MiB.
	bodyLimit := int64(encodedLimit) + int64(browserauth.BrowserAuthOuterIngressBytes)
	fields, ok := readStrictBody(w, request, layerCreateSchema, bodyLimit)
	if !ok {
		return
	}
	kind, _ := decodeJSONString(fields["authoringKind"])
	if kind == "native-declaration" {
		r.createStandingDeclaration(w, request, session, key, fields)
		return
	}
	if kind != "profile" {
		writeNoStoreJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "invalid-layer-claim"})
		return
	}
	selector, err := decodeStrictObject(fields["selector"], layerSelectorSchema)
	if err != nil {
		layerBadRequest(w)
		return
	}
	selectorKind, _ := decodeJSONString(selector["kind"])
	name, _ := decodeJSONString(fields["displayName"])
	input := layercompose.AssignmentInput{SelectorKind: selectorKind, DisplayName: name}
	switch selectorKind {
	case "device":
		if len(selector) != 2 {
			layerBadRequest(w)
			return
		}
		id, ok := decodeLayerUUID(selector["enrolmentId"])
		if !ok {
			layerBadRequest(w)
			return
		}
		input.EnrolmentID = id
	case "group":
		if len(selector) != 2 {
			layerBadRequest(w)
			return
		}
		id, ok := decodeLayerUUID(selector["groupId"])
		if !ok {
			layerBadRequest(w)
			return
		}
		input.GroupID = id
	case "all-devices":
		if _, mixed := selector["enrolmentId"]; mixed {
			layerBadRequest(w)
			return
		}
		if _, mixed := selector["groupId"]; mixed {
			layerBadRequest(w)
			return
		}
		if raw, supplied := selector["platform"]; supplied {
			platform, _ := decodeJSONString(raw)
			if platform != "macos" && platform != "ios" {
				layerBadRequest(w)
				return
			}
			input.Platform = &platform
		}
		if raw, supplied := selector["excludeGroupIds"]; supplied {
			ids, valid := decodeLayerExclusions(raw)
			if !valid || input.Platform == nil || *input.Platform != "ios" {
				layerBadRequest(w)
				return
			}
			input.ExcludeGroupIDs = ids
		}
	default:
		layerBadRequest(w)
		return
	}
	claim, err := decodeStrictObject(fields["claim"], layerCreateClaimSchema)
	if err != nil {
		layerBadRequest(w)
		return
	}
	if ref, supplied := claim["libraryProfileId"]; supplied {
		id, ok := decodeLayerUUID(ref)
		if !ok || len(claim) != 1 || (input.SelectorKind != "all-devices" && input.SelectorKind != "group") {
			layerBadRequest(w)
			return
		}
		input.LibraryProfileID = &id
	} else {
		raw, document, absent, ok := r.claim(fields["claim"])
		if !ok {
			layerBadRequest(w)
			return
		}
		input.ProfileRaw, input.ProfileDocumentID, input.AbsentKeys = raw, document, absent
	}
	result, err := r.config.Authoring.Create(request.Context(), session, input, key)
	if err != nil {
		layerFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusCreated, map[string]any{"assignmentId": result.AssignmentID, "revision": result.Revision, "state": "evaluation_pending"})
}

// createStandingDeclaration assigns a saved native declaration to all devices,
// optionally limited to one platform and less excluded groups (#3057). Native
// declarations take only the all-devices selector here; device assignment
// stays on the declarations routes and group assignment on cohorts.
func (r mdmLayerRoutes) createStandingDeclaration(w http.ResponseWriter, request *http.Request, session auth.Session, key string, fields map[string]json.RawMessage) {
	selector, err := decodeStrictObject(fields["selector"], layerSelectorSchema)
	if err != nil {
		layerBadRequest(w)
		return
	}
	if selectorKind, _ := decodeJSONString(selector["kind"]); selectorKind != "all-devices" {
		writeNoStoreJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "invalid-layer-claim"})
		return
	}
	_, enrolment := selector["enrolmentId"]
	_, group := selector["groupId"]
	if enrolment || group {
		layerBadRequest(w)
		return
	}
	name, _ := decodeJSONString(fields["displayName"])
	input := layercompose.StandingDeclarationInput{DisplayName: name}
	if raw, supplied := selector["platform"]; supplied {
		selected, _ := decodeJSONString(raw)
		if !platform.Known(selected) {
			layerBadRequest(w)
			return
		}
		input.Platform = &selected
	}
	if raw, supplied := selector["excludeGroupIds"]; supplied {
		ids, valid := decodeLayerExclusions(raw)
		if !valid {
			layerBadRequest(w)
			return
		}
		input.ExcludeGroupIDs = ids
	}
	claim, err := decodeStrictObject(fields["claim"], layerCreateClaimSchema)
	if err != nil || len(claim) != 1 {
		layerBadRequest(w)
		return
	}
	declaration, ok := decodeLayerUUID(claim["declarationId"])
	if !ok {
		layerBadRequest(w)
		return
	}
	input.DeclarationID = declaration
	result, err := r.config.Authoring.CreateStandingDeclaration(request.Context(), session, input, key)
	if err != nil {
		layerFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusCreated, map[string]any{"assignmentId": result.AssignmentID, "revision": result.Revision, "state": "evaluation_pending"})
}

func (r mdmLayerRoutes) previewGroupProfile(w http.ResponseWriter, request *http.Request) {
	if _, ok := r.mutationRequest(request); !ok {
		layerBadRequest(w)
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	fields, ok := r.browser.strictBody(w, request, layerGroupPreviewSchema)
	if !ok {
		return
	}
	profile, validProfile := decodeLayerUUID(fields["libraryProfileId"])
	group, validGroup := decodeLayerUUID(fields["groupId"])
	if !validProfile || !validGroup {
		layerBadRequest(w)
		return
	}
	preview, err := r.config.Authoring.PreviewGroupProfile(request.Context(), session, profile, group)
	if err != nil {
		layerFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, preview)
}

func (r mdmLayerRoutes) previewStandingMobile(w http.ResponseWriter, request *http.Request) {
	if _, ok := r.mutationRequest(request); !ok {
		layerBadRequest(w)
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	limits, err := adminapi.CohortLimitsV1()
	if err != nil {
		layerFailure(w, err)
		return
	}
	// #nosec G115 -- the limits reader verifies the signed bound.
	fields, ok := readStrictBody(w, request, layerMobilePreviewSchema, int64(limits.RequestBytes))
	if !ok {
		return
	}
	profile, validProfile := decodeLayerUUID(fields["libraryProfileId"])
	exclusions, validExclusions := decodeLayerExclusions(fields["excludeGroupIds"])
	if !validProfile || !validExclusions {
		layerBadRequest(w)
		return
	}
	preview, err := r.config.Authoring.PreviewStandingMobile(request.Context(), session, profile, exclusions)
	if err != nil {
		layerFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, preview)
}

func decodeLayerExclusions(raw json.RawMessage) ([]uuid.UUID, bool) {
	if raw == nil {
		return nil, true
	}
	var values []json.RawMessage
	if json.Unmarshal(raw, &values) != nil {
		return nil, false
	}
	ids := make([]uuid.UUID, 0, len(values))
	for _, value := range values {
		id, ok := decodeLayerUUID(value)
		if !ok {
			return nil, false
		}
		ids = append(ids, id)
	}
	return ids, true
}

func (r mdmLayerRoutes) revise(w http.ResponseWriter, request *http.Request) {
	key, ok := r.mutationRequest(request)
	id, idErr := canonicalid.Read(chi.URLParam(request, "assignmentId"))
	if !ok || idErr != nil {
		layerBadRequest(w)
		return
	}
	fields, ok := r.browser.strictBody(w, request, layerRevisionSchema)
	if !ok {
		return
	}
	input := layercompose.RevisionInput{}
	if state, exists := fields["state"]; exists {
		input.State, _ = decodeJSONString(state)
	} else {
		input.State = "claim"
	}
	if expected, exists := fields["expectedRevision"]; exists {
		// A checked revision is a retraction without a claim, or a claim
		// that is exactly one library reference.
		_, claimed := fields["claim"]
		if json.Unmarshal(expected, &input.ExpectedRevision) != nil || input.ExpectedRevision <= 0 || (input.State != "retracted" || claimed) && (input.State != "claim" || !claimed) {
			layerBadRequest(w)
			return
		}
	}
	if claim, exists := fields["claim"]; exists {
		claimFields, err := decodeStrictObject(claim, layerRevisionClaimSchema)
		if err != nil {
			layerBadRequest(w)
			return
		}
		if ref, supplied := claimFields["libraryProfileId"]; supplied {
			// A library revision replaces every other claim field.
			libraryProfileID, valid := decodeLayerUUID(ref)
			if !valid || len(claimFields) != 1 {
				layerBadRequest(w)
				return
			}
			input.LibraryProfileID = &libraryProfileID
		} else if input.ExpectedRevision > 0 {
			layerBadRequest(w)
			return
		} else {
			raw, document, absent, valid := r.claim(claim)
			if !valid {
				layerBadRequest(w)
				return
			}
			input.ProfileRaw, input.ProfileDocumentID, input.AbsentKeys = raw, document, absent
		}
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	result, err := r.config.Authoring.Revise(request.Context(), session, id, input, key)
	if err != nil {
		layerFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusAccepted, map[string]any{"assignmentId": result.AssignmentID, "revision": result.Revision, "state": "evaluation_pending"})
}
func (r mdmLayerRoutes) claim(raw json.RawMessage) ([]byte, uuid.UUID, []string, bool) {
	fields, err := decodeStrictObject(raw, layerClaimSchema)
	if err != nil {
		return nil, uuid.Nil, nil, false
	}
	var profile []byte
	var document uuid.UUID
	var absent []string
	if object, exists := fields["profile"]; exists {
		profileFields, err := decodeStrictObject(object, layerProfileSchema)
		if err != nil || len(profileFields) != 1 {
			return nil, uuid.Nil, nil, false
		}
		if encoded, exists := profileFields["rawBase64"]; exists {
			value, ok := decodeJSONString(encoded)
			if !ok || strings.ContainsAny(value, "\r\n") || uint64(len(value)) > r.config.UploadBytes*2 {
				return nil, uuid.Nil, nil, false
			}
			profile, err = base64.StdEncoding.DecodeString(value)
			if err != nil || len(profile) == 0 || uint64(len(profile)) > r.config.UploadBytes || base64.StdEncoding.EncodeToString(profile) != value {
				return nil, uuid.Nil, nil, false
			}
		} else {
			var ok bool
			document, ok = decodeLayerUUID(profileFields["pppcDocumentId"])
			if !ok {
				return nil, uuid.Nil, nil, false
			}
		}
	}
	if values, exists := fields["absentKeys"]; exists {
		if err := json.Unmarshal(values, &absent); err != nil {
			return nil, uuid.Nil, nil, false
		}
	}
	return profile, document, absent, true
}
func (r mdmLayerRoutes) read(w http.ResponseWriter, request *http.Request) {
	id, err := canonicalid.Read(chi.URLParam(request, "assignmentId"))
	if !r.readRequest(request) || err != nil {
		layerBadRequest(w)
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	result, err := r.config.Authoring.Read(request.Context(), session, id)
	if err != nil {
		layerFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, result)
}

// pagedRead validates a GET whose only permitted query parameter is an
// optional opaque cursor.
func (r mdmLayerRoutes) pagedRead(request *http.Request) (string, bool) {
	query := request.URL.Query()
	cursor := query.Get("cursor")
	valid := validLayerReadTransport(request)
	return cursor, valid && len(query) <= 1 && (len(query) == 0 || len(query["cursor"]) == 1) && len(cursor) <= 128
}

// listGroupAssignments pages the standing group profile assignments, or
// finds one active assignment for a console link from its group.
func (r mdmLayerRoutes) listGroupAssignments(w http.ResponseWriter, request *http.Request) {
	cursor, ok := r.pagedRead(request)
	var filter uuid.UUID
	query := request.URL.Query()
	if ids, filtered := query["assignmentId"]; filtered {
		if len(ids) != 1 || len(query) != 1 || request.URL.RawQuery != "assignmentId="+ids[0] || !validLayerReadTransport(request) {
			layerBadRequest(w)
			return
		}
		var err error
		filter, err = canonicalid.Read(ids[0])
		ok = err == nil
	}
	if !ok {
		layerBadRequest(w)
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	if r.config.PageItems == 0 {
		writeFailure(w, FailureSet{Dependency: errors.New("layer page size unavailable")})
		return
	}
	var result layercompose.GroupAssignmentPage
	var err error
	if filter == uuid.Nil {
		result, err = r.config.Authoring.ListGroupAssignments(request.Context(), session, cursor, r.config.PageItems)
	} else {
		result, err = r.config.Authoring.ReadGroupAssignment(request.Context(), session, filter)
	}
	if err != nil {
		layerFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, result)
}

// members pages the current and removed members of a group assignment with each
// one's latest delivery state. Only an optional opaque cursor is accepted.
func (r mdmLayerRoutes) members(w http.ResponseWriter, request *http.Request) {
	id, err := canonicalid.Read(chi.URLParam(request, "assignmentId"))
	cursor, valid := r.pagedRead(request)
	if !valid || err != nil {
		layerBadRequest(w)
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	if r.config.PageItems == 0 {
		writeFailure(w, FailureSet{Dependency: errors.New("layer member page size unavailable")})
		return
	}
	result, err := r.config.Authoring.ListMembers(request.Context(), session, id, cursor, r.config.PageItems)
	if err != nil {
		layerFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, result)
}
func (r mdmLayerRoutes) priority(w http.ResponseWriter, request *http.Request) {
	key, ok := r.mutationRequest(request)
	id, err := canonicalid.Read(chi.URLParam(request, "groupId"))
	if !ok || err != nil {
		layerBadRequest(w)
		return
	}
	fields, ok := r.browser.strictBody(w, request, layerPrioritySchema)
	if !ok {
		return
	}
	var priority int
	if err := json.Unmarshal(fields["priority"], &priority); err != nil {
		layerBadRequest(w)
		return
	}
	var expected *int64
	if raw, exists := fields["expectedPriorityRevision"]; exists {
		var revision int64
		if json.Unmarshal(raw, &revision) != nil || revision < 0 {
			layerBadRequest(w)
			return
		}
		expected = &revision
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	var result layercompose.PriorityRevision
	if expected == nil {
		result, err = r.config.Authoring.SetGroupPriority(request.Context(), session, id, priority, key)
	} else {
		result, err = r.config.Authoring.SetGroupPriorityAt(request.Context(), session, id, priority, *expected, key)
	}
	if err != nil {
		layerFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, result)
}

// readPriority returns the group's current layer priority and its revision.
// An existing group without one answers with a null priority at revision zero.
func (r mdmLayerRoutes) readPriority(w http.ResponseWriter, request *http.Request) {
	target := chi.URLParam(request, "groupId")
	id, err := canonicalid.Read(target)
	if !r.readRequest(request) || err != nil {
		layerBadRequest(w)
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	result, err := r.config.Authoring.ReadGroupPriority(request.Context(), session, id)
	if err != nil {
		layerFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, result)
}
func (r mdmLayerRoutes) suggestions(w http.ResponseWriter, request *http.Request) {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		layerFailure(w, err)
		return
	}
	query, ok := linkSuggestionQuery(request, limits.CursorUTF8Bytes)
	if !ok || !validLayerReadTransport(request) {
		layerBadRequest(w)
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	page, err := r.config.Correlation.LinkSuggestions(request.Context(), session, query)
	if err != nil {
		layerFailure(w, err)
		return
	}
	if data, err := json.Marshal(page); err != nil || uint64(len(data))+1 > limits.ResponseBytes {
		layerFailure(w, deviceread.ErrUnavailable)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, page)
}

func linkSuggestionQuery(request *http.Request, maximum uint64) (deviceread.LinkSuggestionQuery, bool) {
	var query deviceread.LinkSuggestionQuery
	if request.URL.RawQuery == "" {
		return query, true
	}
	values, ok := closedQuery(request, nil, "deviceId", "enrolmentId", "cursor")
	if !ok || len(values) != 1 || strings.Contains(request.URL.RawQuery, "&") {
		return query, false
	}
	if id := values.Get("deviceId"); id != "" {
		parsed, err := canonicalid.Read(id)
		return deviceread.LinkSuggestionQuery{DeviceID: parsed}, err == nil
	}
	if id := values.Get("enrolmentId"); id != "" {
		parsed, err := canonicalid.Read(id)
		return deviceread.LinkSuggestionQuery{EnrolmentID: parsed}, err == nil
	}
	cursor := values.Get("cursor")
	if cursor == "" || uint64(len(cursor)) > maximum {
		return query, false
	}
	channel, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
	if err != nil || !utf8.Valid(channel) || base64.RawURLEncoding.EncodeToString(channel) != cursor || strings.ContainsRune(string(channel), 0) {
		return query, false
	}
	query.After = string(channel)
	return query, true
}

func (r mdmLayerRoutes) resolve(w http.ResponseWriter, request *http.Request) {
	key, ok := r.mutationRequest(request)
	channel := chi.URLParam(request, "deviceChannelId")
	if !ok || channel == "" || len(channel) > 255 {
		layerBadRequest(w)
		return
	}
	fields, ok := r.browser.strictBody(w, request, layerResolutionSchema)
	if !ok {
		return
	}
	var agent *uuid.UUID
	if string(fields["agentDeviceId"]) != "null" {
		id, ok := decodeLayerUUID(fields["agentDeviceId"])
		if !ok {
			layerBadRequest(w)
			return
		}
		agent = &id
	}
	var expected *uuid.UUID
	if raw, present := fields["expectedAgentDeviceId"]; present {
		id := uuid.Nil
		if string(raw) != "null" {
			id, ok = decodeLayerUUID(raw)
			if !ok || id == uuid.Nil {
				layerBadRequest(w)
				return
			}
		}
		expected = &id
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	result, err := r.config.Correlation.ResolveReviewedCorrelation(request.Context(), session, channel, agent, expected, key)
	if err != nil {
		layerFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, result)
}
func (r mdmLayerRoutes) setControl(w http.ResponseWriter, request *http.Request) {
	key, ok := r.mutationRequest(request)
	if !ok {
		layerBadRequest(w)
		return
	}
	fields, ok := r.browser.strictBody(w, request, layerControlSchema)
	if !ok {
		return
	}
	paused := string(fields["paused"]) == "true"
	reason := ""
	if value, exists := fields["reason"]; exists {
		reason, _ = decodeJSONString(value)
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	result, err := r.config.Control.SetPaused(request.Context(), session, paused, reason, key)
	if err != nil {
		layerFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, result)
}
func (r mdmLayerRoutes) getControl(w http.ResponseWriter, request *http.Request) {
	if !r.readRequest(request) {
		layerBadRequest(w)
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	result, err := r.config.Control.GetControl(request.Context(), session)
	if err != nil {
		layerFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, result)
}
func decodeLayerUUID(raw json.RawMessage) (uuid.UUID, bool) {
	value, ok := decodeJSONString(raw)
	if !ok {
		return uuid.Nil, false
	}
	id, err := canonicalid.Read(value)
	return id, err == nil
}
func layerBadRequest(w http.ResponseWriter) { writeFailure(w, FailureSet{Schema: errInvalidRequest}) }
func layerFailure(w http.ResponseWriter, err error) {
	if writePublishedProfileConflict(w, err) || codeownership.WriteConflict(w, err) {
		return
	}
	switch {
	case errors.Is(err, layercompose.ErrForbidden), errors.Is(err, deviceread.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, layercompose.ErrNotFound), errors.Is(err, deviceread.ErrNotFound):
		writeFailure(w, FailureSet{Resource: err})
	case errors.Is(err, layercompose.ErrStaleRevision):
		writeNoStoreJSON(w, http.StatusConflict, map[string]any{"error": "invalid-state", "cause": "stale-assignment-revision", "retryable": false, "requestId": ensureRequestID(w)})
	case errors.Is(err, layercompose.ErrStalePriorityRevision):
		writeNoStoreJSON(w, http.StatusConflict, map[string]any{"error": "invalid-state", "cause": "stale-priority-revision", "retryable": false, "requestId": ensureRequestID(w)})
	case errors.Is(err, profiles.ErrProfileUUIDReused), errors.Is(err, layercompose.ErrConflict), errors.Is(err, deviceread.ErrConflict), errors.Is(err, deviceread.ErrAgentAlreadyCorrelated), errors.Is(err, deviceread.ErrTupleMismatch):
		writeFailure(w, FailureSet{State: err})
	case errors.Is(err, layercompose.ErrInvalid), errors.Is(err, deviceread.ErrInvalidInput):
		body := map[string]string{"error": "invalid-layer-request"}
		var refusal *declarative.StandingRefusal
		if errors.As(err, &refusal) {
			body["cause"] = refusal.Cause
		}
		writeNoStoreJSON(w, http.StatusUnprocessableEntity, body)
	default:
		writeFailure(w, FailureSet{Dependency: err})
	}
}
