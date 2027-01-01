package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

type MDMDeclarationAuthority interface {
	AuthorizeMutation(context.Context, auth.Session) error
	AuthorizeSync(context.Context, auth.Session) error
}

type MDMDeclarationService interface {
	Save(context.Context, auth.Session, declarative.OperatorSaveRequest, string) (declarative.OperatorResult, error)
	// Rename changes or clears (empty name) the display name of a declaration
	// without saving a revision.
	Rename(ctx context.Context, session auth.Session, declarationID, displayName string) (declarative.OperatorResult, error)
	Assign(context.Context, auth.Session, string, string, string) (declarative.OperatorResult, error)
	Unassign(context.Context, auth.Session, string, string, string) (declarative.OperatorResult, error)
	Enable(context.Context, auth.Session, string, string) (declarative.OperatorResult, error)
	Sync(context.Context, auth.Session, string, string) (declarative.OperatorResult, error)
}

type MDMDeadlineAcknowledgementService interface {
	AssignAcknowledged(context.Context, auth.Session, string, string, string, []updateenforcement.Acknowledgement) (declarative.OperatorResult, error)
	UnassignAcknowledged(context.Context, auth.Session, string, string, string, []updateenforcement.Acknowledgement) (declarative.OperatorResult, error)
}

type MDMDeclarationRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Authority      MDMDeclarationAuthority
	Service        MDMDeclarationService
	ExpectedOrigin string
}

func MountMDMDeclarationRoutes(router chi.Router, config MDMDeclarationRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Authority == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("MDM declaration routes require browser dependencies and a canonical HTTPS origin")
	}
	routes := mdmDeclarationRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodPost, "/api/v1/mdm/declarations", agentOperation{authz.OperationsCreate, routes.save})
	router.Method(http.MethodPost, mdmDeclarationUploadPath, agentOperation{authz.OperationsCreate, routes.upload})
	router.Method(http.MethodPut, "/api/v1/mdm/declarations/{declarationId}/display-name", agentOperation{authz.OperationsCreate, routes.rename})
	router.Method(http.MethodPost, "/api/v1/mdm/declarations/assignments", agentOperation{authz.OperationsCreate, routes.assign})
	router.Method(http.MethodPost, "/api/v1/mdm/declarations/unassignments", agentOperation{authz.OperationsCreate, routes.unassign})
	router.Method(http.MethodPost, "/api/v1/mdm/enrolments/{enrolmentId}/declarative-management", agentOperation{authz.OperationsCreate, routes.enable})
	router.Method(http.MethodPost, "/api/v1/mdm/enrolments/{enrolmentId}/declarative-management/sync", agentOperation{authz.MDMRemoteOperations, routes.sync})
	return nil
}

// declarationDeadlineBody preserves the closed existing declaration grammar,
// adding only a bounded inline acknowledgement array. The duplicate-member
// walk runs before removing that field, including at every nested level.
func declarationDeadlineBody(writer http.ResponseWriter, request *http.Request, schema strictObject) (map[string]json.RawMessage, []updateenforcement.Acknowledgement, bool) {
	fields, acks, _, ok := declarationBody(writer, request, schema, false)
	return fields, acks, ok
}

// declarationBody is declarationDeadlineBody for a route that may also carry
// protectedValues (relay header credentials supplied beside the payload). The
// member is read only when allowProtected is set; every other route keeps
// refusing it as an unknown member. Its values are never echoed or logged.
func declarationBody(writer http.ResponseWriter, request *http.Request, schema strictObject, allowProtected bool) (map[string]json.RawMessage, []updateenforcement.Acknowledgement, []declarative.ProtectedValueInput, bool) {
	fail := func() (map[string]json.RawMessage, []updateenforcement.Acknowledgement, []declarative.ProtectedValueInput, bool) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return nil, nil, nil, false
	}
	if request.Body == nil {
		return fail()
	}
	limit := int64(browserauth.BrowserAuthOuterIngressBytes)
	raw, err := io.ReadAll(io.LimitReader(request.Body, limit+1))
	limits, limitErr := adminapi.CohortLimitsV1()
	if err != nil || limitErr != nil || int64(len(raw)) > limit || validateRawJSONEncoding(raw) != nil || uniqueCohortJSON(json.NewDecoder(bytes.NewReader(raw)), 0, limits.Rules) != nil {
		return fail()
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return fail()
	}
	var acks []updateenforcement.Acknowledgement
	if approvalRaw, present := fields["deadlineAcknowledgements"]; present {
		decoder := json.NewDecoder(bytes.NewReader(approvalRaw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&acks) != nil || acks == nil || uint64(len(acks)) > limits.Targets*limits.Workloads {
			return fail()
		}
		delete(fields, "deadlineAcknowledgements")
	}
	var protected []declarative.ProtectedValueInput
	if protectedRaw, present := fields["protectedValues"]; present && allowProtected {
		var valid bool
		if protected, valid = decodeProtectedValues(protectedRaw); !valid {
			return fail()
		}
		delete(fields, "protectedValues")
	}
	if _, restore := fields["restoreRevisionId"]; allowProtected && restore {
		if len(acks) > 0 || len(protected) > 0 {
			return fail()
		}
		schema = strictObject{fields: map[string]strictRule{"declarationId": {kind: strictString}, "restoreRevisionId": {kind: strictString}, "expectedRevisionId": {kind: strictString}, "expectedEnrolmentIds": {kind: strictStringArray}}, required: required("declarationId", "restoreRevisionId", "expectedRevisionId", "expectedEnrolmentIds")}
	}
	remainder, err := json.Marshal(fields)
	if err != nil {
		return fail()
	}
	fields, err = decodeStrictObject(remainder, schema)
	if err != nil {
		return fail()
	}
	return fields, acks, protected, true
}

// decodeProtectedValues reads the closed protectedValues grammar. Every member
// name is matched exactly, including its case, and each entry is one of
// {relayIndex, header, value}, {relayIndex, header, keep: true} and
// {relayIndex, header, remove: true}.
func decodeProtectedValues(raw json.RawMessage) ([]declarative.ProtectedValueInput, bool) {
	limits, err := adminapi.LimitsV1()
	var entries []json.RawMessage
	if err != nil || json.Unmarshal(raw, &entries) != nil || len(entries) == 0 || uint64(len(entries)) > limits.DeclarationProtectedValueItems {
		return nil, false
	}
	inputs := make([]declarative.ProtectedValueInput, 0, len(entries))
	for _, entry := range entries {
		var members map[string]json.RawMessage
		if json.Unmarshal(entry, &members) != nil || len(members) != 3 || !protectedRelayIndex.Match(members["relayIndex"]) {
			return nil, false
		}
		index, err := strconv.Atoi(string(members["relayIndex"]))
		header, headerOK := decodeJSONString(members["header"])
		if err != nil || !headerOK {
			return nil, false
		}
		input := declarative.ProtectedValueInput{RelayIndex: index, Header: header}
		if value, present := members["value"]; present {
			var valueOK bool
			if input.Value, valueOK = decodeJSONString(value); !valueOK || input.Value == "" {
				return nil, false
			}
		} else {
			input.Keep = string(members["keep"]) == "true"
			input.Remove = string(members["remove"]) == "true"
			if input.Keep == input.Remove {
				return nil, false
			}
		}
		inputs = append(inputs, input)
	}
	return inputs, true
}

// protectedRelayIndex is the JSON spelling of a relay index: a plain
// non-negative integer.
var protectedRelayIndex = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

type mdmDeclarationRoutes struct {
	config  MDMDeclarationRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes mdmDeclarationRoutes) save(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, acknowledgements, protectedValues, ok := declarationBody(writer, request, mdmDeclarationSaveSchema, true)
	if !ok {
		return
	}
	if raw, restore := fields["restoreRevisionId"]; restore {
		source, _ := decodeJSONString(raw)
		current, _ := decodeJSONString(fields["expectedRevisionId"])
		id, _ := decodeJSONString(fields["declarationId"])
		targets, valid := decodeMDMDeclarationIDs(fields["expectedEnrolmentIds"])
		key, keyOK := routes.idempotencyKey(request)
		if !keyOK || !valid || !canonicalid.Valid(source) || !canonicalid.Valid(current) || !canonicalid.Valid(id) || source == current {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		session, ok := routes.authorize(writer, request)
		if !ok {
			return
		}
		result, err := routes.config.Service.Save(request.Context(), session, declarative.OperatorSaveRequest{DeclarationID: id, Restore: &declarative.RevisionRestore{Source: source, Current: current, Targets: targets}}, key)
		routes.writeResult(writer, result, err)
		return
	}
	input, ok := declarationSaveFields(fields)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	publicAsset := declarative.RequestsPublicDataAsset(input.DeclarationClass, input.DeclarationType, input.Payload)
	if raw, present := fields["asset"]; present {
		if publicAsset || input.DeclarationClass != "asset" || declarative.InlineAssetType(input.DeclarationType) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		contentType, content, valid := decodeMDMDeclarationAsset(raw)
		if !valid {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		input.Asset = &declarative.OperatorAssetInput{ContentType: contentType, Content: content}
	} else if input.DeclarationClass == "asset" && input.DeclarationID == "" && !declarative.InlineAssetType(input.DeclarationType) && !publicAsset {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	key, keyOK := routes.idempotencyKey(request)
	if !keyOK || (input.DeclarationID == "" && len(input.EnrolmentIDs) == 0) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorize(writer, request)
	if !ok {
		return
	}
	input.DeadlineAcknowledgements, input.ProtectedValues = acknowledgements, protectedValues
	result, err := routes.config.Service.Save(request.Context(), session, input, key)
	routes.writeResult(writer, result, err)
}

// declarationSaveFields decodes the declaration members that the JSON save
// and the binary upload share. It leaves the file, acknowledgements and
// protected values to the route that carries them.
func declarationSaveFields(fields map[string]json.RawMessage) (declarative.OperatorSaveRequest, bool) {
	class, classOK := decodeJSONString(fields["class"])
	typeName, typeOK := decodeJSONString(fields["type"])
	identifier, identifierOK := decodeJSONString(fields["identifier"])
	encodedPayload, payloadOK := decodeJSONString(fields["payload"])
	ids, idsOK := decodeMDMDeclarationIDs(fields["enrolmentIds"])
	if !classOK || !validMDMDeclarationClass(class) || !typeOK || !validMDMDeclarationType(typeName) || !identifierOK || !validMDMDeclarationIdentifier(identifier) || !payloadOK || !idsOK {
		return declarative.OperatorSaveRequest{}, false
	}
	payload, payloadOK := decodeMDMDeclarationPayload(encodedPayload)
	if !payloadOK {
		return declarative.OperatorSaveRequest{}, false
	}
	input := declarative.OperatorSaveRequest{DeclarationClass: class, DeclarationType: typeName, Identifier: identifier, Payload: payload, EnrolmentIDs: ids}
	if raw, present := fields["declarationId"]; present {
		value, ok := decodeJSONString(raw)
		if !ok || !canonicalid.Valid(value) {
			return declarative.OperatorSaveRequest{}, false
		}
		input.DeclarationID = value
	}
	if raw, present := fields["displayName"]; present {
		value, ok := decodeJSONString(raw)
		if !ok || !declarative.ValidOperatorDisplayName(value) {
			return declarative.OperatorSaveRequest{}, false
		}
		input.DisplayName = value
	}
	return input, true
}

// rename is the rename-only owner update route. The required displayName is
// the whole wire distinction: a name of 1..declarationDisplayNameUtf8Bytes
// bytes sets it, the empty string clears it, and a missing member is a 400 so
// a client that forgets the field cannot wipe a name. It replaces state, so it
// rejects an Idempotency-Key like every owner update route; the CSRF header and
// cookie are checked by authorizeRequest.
func (routes mdmDeclarationRoutes) rename(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) || request.URL.ForceQuery || headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	declarationID := chi.URLParam(request, "declarationId")
	if !canonicalid.Valid(declarationID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmDeclarationRenameSchema)
	if !ok {
		return
	}
	displayName, nameOK := decodeJSONString(fields["displayName"])
	if !nameOK || (displayName != "" && !declarative.ValidOperatorDisplayName(displayName)) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if ok && session.AgentGrant == nil {
		if err := routes.config.Authority.AuthorizeMutation(request.Context(), session); err != nil {
			routes.writeResult(writer, declarative.OperatorResult{}, err)
			return
		}
	}
	if !ok {
		return
	}
	result, err := routes.config.Service.Rename(request.Context(), session, declarationID, displayName)
	routes.writeResult(writer, result, err)
}

func (routes mdmDeclarationRoutes) assign(writer http.ResponseWriter, request *http.Request) {
	routes.assignment(writer, request, false)
}

func (routes mdmDeclarationRoutes) unassign(writer http.ResponseWriter, request *http.Request) {
	routes.assignment(writer, request, true)
}

func (routes mdmDeclarationRoutes) assignment(writer http.ResponseWriter, request *http.Request, unassign bool) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, acknowledgements, ok := declarationDeadlineBody(writer, request, mdmDeclarationAssignmentSchema)
	if !ok {
		return
	}
	declarationID, declarationOK := decodeJSONString(fields["declarationId"])
	enrolmentID, enrolmentOK := decodeJSONString(fields["enrolmentId"])
	key, keyOK := routes.idempotencyKey(request)
	if !declarationOK || !canonicalid.Valid(declarationID) || !enrolmentOK || !canonicalid.Valid(enrolmentID) || !keyOK {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorize(writer, request)
	if !ok {
		return
	}
	var result declarative.OperatorResult
	var err error
	if len(acknowledgements) > 0 {
		service, supports := routes.config.Service.(MDMDeadlineAcknowledgementService)
		if !supports {
			writeFailure(writer, FailureSet{Dependency: errInvalidRequest})
			return
		}
		if unassign {
			result, err = service.UnassignAcknowledged(request.Context(), session, declarationID, enrolmentID, key, acknowledgements)
		} else {
			result, err = service.AssignAcknowledged(request.Context(), session, declarationID, enrolmentID, key, acknowledgements)
		}
	} else if unassign {
		result, err = routes.config.Service.Unassign(request.Context(), session, declarationID, enrolmentID, key)
	} else {
		result, err = routes.config.Service.Assign(request.Context(), session, declarationID, enrolmentID, key)
	}
	routes.writeResult(writer, result, err)
}

func (routes mdmDeclarationRoutes) enable(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	enrolmentID := chi.URLParam(request, "enrolmentId")
	if !canonicalid.Valid(enrolmentID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.browser.strictBody(writer, request, mdmDeclarationEnableSchema)
	if !ok {
		return
	}
	if !bytes.Equal(fields["acknowledgeIrreversible"], []byte("true")) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	key, keyOK := routes.idempotencyKey(request)
	if !keyOK {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorize(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.Enable(request.Context(), session, enrolmentID, key)
	routes.writeResult(writer, result, err)
}

func (routes mdmDeclarationRoutes) sync(writer http.ResponseWriter, request *http.Request) {
	if !routes.validSyncMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	enrolmentID := chi.URLParam(request, "enrolmentId")
	if !canonicalid.Valid(enrolmentID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, ok := routes.browser.strictBody(writer, request, mdmDeclarativeSyncSchema); !ok {
		return
	}
	key, keyOK := routes.idempotencyKey(request)
	if !keyOK {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeSync(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.Sync(request.Context(), session, enrolmentID, key)
	routes.writeResult(writer, result, err)
}

func (routes mdmDeclarationRoutes) validMutation(request *http.Request) bool {
	return request != nil && request.URL.RawQuery == "" && exactSingletonHeader(request, "Content-Type", "application/json") && ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) && ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") && !headerPresent(request, "Content-Encoding")
}

func (routes mdmDeclarationRoutes) validSyncMutation(request *http.Request) bool {
	return request != nil && request.URL != nil && !request.URL.ForceQuery && routes.validMutation(request)
}

func (routes mdmDeclarationRoutes) idempotencyKey(request *http.Request) (string, bool) {
	key, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	return key, ok && adminapi.MDMIdempotencyKeyLengthOK(len(key))
}

func (routes mdmDeclarationRoutes) authorize(writer http.ResponseWriter, request *http.Request) (auth.Session, bool) {
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return auth.Session{}, false
	}
	if err := routes.config.Authority.AuthorizeMutation(request.Context(), session); err != nil {
		routes.writeResult(writer, declarative.OperatorResult{}, err)
		return auth.Session{}, false
	}
	return session, true
}

func (routes mdmDeclarationRoutes) authorizeSync(writer http.ResponseWriter, request *http.Request) (auth.Session, bool) {
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return auth.Session{}, false
	}
	if err := routes.config.Authority.AuthorizeSync(request.Context(), session); err != nil {
		routes.writeResult(writer, declarative.OperatorResult{}, err)
		return auth.Session{}, false
	}
	return session, true
}

func (routes mdmDeclarationRoutes) writeResult(writer http.ResponseWriter, result declarative.OperatorResult, err error) {
	if err != nil {
		var deadlineConflict *updateenforcement.Conflict
		if errors.As(err, &deadlineConflict) {
			writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "update-deadline-acknowledgement-required", "deadlineExtensions": deadlineConflict.Required, "deadlineMutationFingerprint": deadlineConflict.MutationFingerprint, "requestId": ensureRequestID(writer)})
			return
		}
		if cause := declarative.SupervisionRefusalCause(err); cause != "" {
			writeNoStoreJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid-request", "cause": cause, "retryable": false, "requestId": ensureRequestID(writer)})
			return
		}
		if refused, ok := declarative.OperatorPayloadRefusal(err); ok {
			body := map[string]any{"error": "invalid-request", "cause": refused.Cause, "retryable": false, "requestId": ensureRequestID(writer)}
			// An over-long or unsafe path (an operator's own dictionary key) is
			// omitted, never truncated.
			if parameter := boundedRefusalParameter(refused.KeyPath); parameter != "" {
				body["parameter"] = parameter
			}
			if identifier := boundedRefusalParameter(refused.Identifier); identifier != "" {
				body["declarationIdentifier"] = identifier
			}
			writeNoStoreJSON(writer, http.StatusBadRequest, body)
			return
		}
		if refused, ok := declarative.OperatorProtectedHeaderRefusal(err); ok {
			body := map[string]any{"error": "invalid-request", "cause": refused.Cause, "retryable": false, "requestId": ensureRequestID(writer)}
			if parameter := boundedRefusalParameter(refused.KeyPath); parameter != "" {
				body["parameter"] = parameter
			}
			writeNoStoreJSON(writer, http.StatusBadRequest, body)
			return
		}
		if cause := declarative.OperatorConflictCause(err); cause != "" {
			writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "invalid-state", "cause": cause, "retryable": false, "requestId": ensureRequestID(writer)})
			return
		}
		if cause := declarative.DisplayNameRepairCause(err); cause != "" {
			writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "invalid-state", "cause": cause, "retryable": false, "requestId": ensureRequestID(writer)})
			return
		}
		switch {
		case errors.Is(err, declarative.ErrOperatorInvalidRequest):
			writeFailure(writer, FailureSet{Schema: err})
		case errors.Is(err, declarative.ErrOperatorForbidden):
			writeFailure(writer, FailureSet{Authorization: err})
		case errors.Is(err, declarative.ErrOperatorConflict):
			writeFailure(writer, FailureSet{State: err})
		default:
			writeFailure(writer, FailureSet{Dependency: err})
		}
		return
	}
	if (result.Status != http.StatusOK && result.Status != http.StatusAccepted) || len(result.Body) == 0 || !json.Valid(result.Body) {
		writeFailure(writer, FailureSet{Dependency: errors.New("invalid operator response")})
		return
	}
	writeNoStoreJSON(writer, result.Status, result.Body)
}

func decodeMDMDeclarationIDs(raw json.RawMessage) ([]string, bool) {
	var values []json.RawMessage
	if err := json.Unmarshal(raw, &values); err != nil || values == nil || len(values) > 64 {
		return nil, false
	}
	ids := make([]uuid.UUID, 0, len(values))
	seen := make(map[uuid.UUID]struct{}, len(values))
	for _, rawID := range values {
		value, ok := decodeJSONString(rawID)
		if !ok {
			return nil, false
		}
		id, err := canonicalid.Read(value)
		if err != nil {
			return nil, false
		}
		if _, exists := seen[id]; exists {
			return nil, false
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	sort.Slice(ids, func(left, right int) bool { return bytes.Compare(ids[left][:], ids[right][:]) < 0 })
	result := make([]string, len(ids))
	for index, id := range ids {
		result[index] = id.String()
	}
	return result, true
}
