package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

type DeviceGroupService interface {
	Create(context.Context, groups.CreateInput) (groups.MutationResult, error)
	ReviseAt(context.Context, groups.ReviseInput, uint64) (groups.MutationResult, error)
	List(context.Context, groups.ListInput) (groups.Page, error)
	Read(context.Context, string, string, string) (groups.MutationResult, error)
	ReadRevision(context.Context, string, string, string, uint64) (groups.Revision, error)
}

type deviceGroupDeleter interface {
	DeleteAt(context.Context, string, string, string, uint64) error
}

type DeviceGroupAssignmentReader interface {
	ReadAssignedItems(context.Context, auth.Session, string, groups.AssignmentRuntimes, uint64) (groups.AssignedItems, error)
}

type DeviceGroupRoutesConfig struct {
	Sessions                                            OwnerEnrollmentSessions
	Service                                             DeviceGroupService
	Assignments                                         DeviceGroupAssignmentReader
	assignmentRuntimes                                  groups.AssignmentRuntimes
	AgentRollouts                                       AgentRolloutDeliveryService
	ExpectedOrigin                                      string
	IngressBytes, CursorUTF8Bytes, ResponseBytes        uint64
	NameUTF8Bytes, DescriptionUTF8Bytes, MaximumTargets uint64
}

func MountDeviceGroupRoutes(router chi.Router, config DeviceGroupRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) ||
		!validDeviceGroupBound(config.IngressBytes) || !validDeviceGroupBound(config.CursorUTF8Bytes) || !validDeviceGroupBound(config.ResponseBytes) ||
		!validDeviceGroupBound(config.NameUTF8Bytes) || !validDeviceGroupBound(config.DescriptionUTF8Bytes) || !validDeviceGroupBound(config.MaximumTargets) {
		return errors.New("complete device-group route dependencies and limits are required")
	}
	routes := deviceGroupRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/device-groups", agentOperation{authz.DeviceGroupsRead, routes.list})
	router.Method(http.MethodPost, "/api/v1/device-groups", agentOperation{authz.DeviceGroupsManage, routes.create})
	router.Method(http.MethodGet, "/api/v1/device-groups/{groupId}", agentOperation{authz.DeviceGroupsRead, routes.read})
	router.Method(http.MethodDelete, "/api/v1/device-groups/{groupId}", agentOperation{authz.DeviceGroupsManage, routes.delete})
	if config.Assignments != nil {
		router.Method(http.MethodGet, "/api/v1/device-groups/{groupId}/assigned-items", agentOperation{authz.DeviceGroupsRead, routes.readAssignedItems})
	}
	// The save is an Owner decision about enrolment; a credential needs the
	// enrolment approval authority its issuing Owner holds.
	router.Method(http.MethodGet, deviceGroupAgentRolloutPath, agentOperation{authz.DeviceGroupsRead, routes.readAgentRollout})
	router.Method(http.MethodPut, deviceGroupAgentRolloutPath, agentOperation{authz.ApproveDeviceEnrollment, routes.saveAgentRollout})
	router.Method(http.MethodGet, deviceGroupAgentRolloutDeliveriesPath, agentOperation{authz.DeviceGroupsRead, routes.listAgentRolloutDeliveries})
	router.Method(http.MethodPost, mdmAgentRolloutRetryPath, agentOperation{authz.ApproveDeviceEnrollment, routes.retryAgentRollout})
	router.Method(http.MethodPost, "/api/v1/device-groups/{groupId}/revisions", agentOperation{authz.DeviceGroupsManage, routes.revise})
	router.Method(http.MethodPost, deviceGroupAppRemovalsPath, agentOperation{authz.DeviceGroupsManage, routes.readAppRemovals})
	router.Method(http.MethodGet, "/api/v1/device-groups/{groupId}/revisions/{revision}", agentOperation{authz.DeviceGroupsRead, routes.readRevision})
	return nil
}

func validDeviceGroupBound(value uint64) bool { return value > 0 && value < uint64(math.MaxInt64) }

type deviceGroupRoutes struct {
	config  DeviceGroupRoutesConfig
	browser ownerEnrollmentRoutes
}

var deviceGroupMutationSchema = strictObject{fields: map[string]strictRule{
	"name": {kind: strictString}, "description": {kind: strictString}, "endpointIds": {kind: strictStringArray},
	"enrolmentIds": {kind: strictStringArray}, "expectedRevision": {kind: strictNumber},
}, required: required("name", "endpointIds")}

// maximumDeviceGroupExpectedRevision is the largest integer a browser client
// can hold exactly.
const maximumDeviceGroupExpectedRevision = uint64(1<<53 - 1)

const staleDeviceGroupRevisionMessage = "This group changed while you were editing. Reload it and apply your change again. Nothing was saved."

func (routes deviceGroupRoutes) create(writer http.ResponseWriter, request *http.Request) {
	if !routes.validPOST(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	input, ok := routes.mutation(request)
	if !ok || input.expected != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	idempotency, fingerprint := deviceGroupDigests("create", "", input, 0)
	result, err := routes.config.Service.Create(request.Context(), groups.CreateInput{UserID: session.UserID, SessionID: session.ID, Name: input.name, Description: input.description, EndpointIDs: input.endpoints, EnrolmentIDs: input.enrolments, IdempotencyDigest: idempotency[:], RequestFingerprint: fingerprint[:]})
	if err != nil {
		writeDeviceGroupFailure(writer, err)
		return
	}
	routes.write(writer, http.StatusCreated, map[string]groups.MutationResult{"result": result})
}

func (routes deviceGroupRoutes) revise(writer http.ResponseWriter, request *http.Request) {
	if !routes.validPOST(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	groupID := chi.URLParam(request, "groupId")
	input, ok := routes.mutation(request)
	if !canonicalid.Valid(groupID) || !ok || (input.enrolments != nil && (input.expected == nil || *input.expected == 0)) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	var expectedRevision uint64
	if input.expected != nil {
		expectedRevision = *input.expected
	}
	idempotency, fingerprint := deviceGroupDigests("revise", groupID, input, expectedRevision)
	result, err := routes.config.Service.ReviseAt(request.Context(), groups.ReviseInput{UserID: session.UserID, SessionID: session.ID, GroupID: groupID, Name: input.name, Description: input.description, EndpointIDs: input.endpoints, EnrolmentIDs: input.enrolments, IdempotencyDigest: idempotency[:], RequestFingerprint: fingerprint[:]}, expectedRevision)
	if err != nil {
		writeDeviceGroupFailure(writer, err)
		return
	}
	if result.Group.ID != groupID || result.Revision.GroupID != groupID {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	routes.write(writer, http.StatusOK, map[string]groups.MutationResult{"result": result})
}

func (routes deviceGroupRoutes) list(writer http.ResponseWriter, request *http.Request) {
	session, search, cursor, ok := routes.readRequest(writer, request)
	if !ok {
		return
	}
	if wantsMatchingCSV(request) {
		writeMatchingCSV(writer, request, "groups", cursor, routes.config.ResponseBytes, groupCSVColumns, func(next string) (matchingPage[groups.Group], error) {
			page, err := routes.config.Service.List(request.Context(), groups.ListInput{UserID: session.UserID, SessionID: session.ID, Search: search, Cursor: next})
			return matchingPage[groups.Group]{items: page.Items, next: page.NextCursor}, err
		}, writeDeviceGroupFailure)
		return
	}
	page, err := routes.config.Service.List(request.Context(), groups.ListInput{UserID: session.UserID, SessionID: session.ID, Search: search, Cursor: cursor})
	if err != nil {
		writeDeviceGroupFailure(writer, err)
		return
	}
	routes.write(writer, http.StatusOK, page)
}

func (routes deviceGroupRoutes) read(writer http.ResponseWriter, request *http.Request) {
	session, search, cursor, ok := routes.readRequest(writer, request)
	groupID := chi.URLParam(request, "groupId")
	if !ok {
		return
	}
	if search != "" || cursor != "" || !canonicalid.Valid(groupID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := routes.config.Service.Read(request.Context(), session.UserID, session.ID, groupID)
	if err != nil {
		writeDeviceGroupFailure(writer, err)
		return
	}
	if result.Group.ID != groupID || result.Revision.GroupID != groupID || result.Revision.Revision != result.Group.CurrentRevision {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	routes.writeCurrent(writer, result)
}

func (routes deviceGroupRoutes) delete(writer http.ResponseWriter, request *http.Request) {
	groupID := chi.URLParam(request, "groupId")
	if !canonicalid.Valid(groupID) || !validBodylessBrowserMutation(request, routes.config.ExpectedOrigin) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	var expected uint64
	if headerPresent(request, "If-Match") {
		match, valid := exactNonEmptyVisibleHeader(request, "If-Match")
		if !valid || len(match) < 3 || match[0] != '"' || match[len(match)-1] != '"' {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		var err error
		expected, err = parseStrictPositiveUint64(match[1 : len(match)-1])
		if err != nil || expected > math.MaxInt64 {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
	}
	service, ok := routes.config.Service.(deviceGroupDeleter)
	if !ok {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	if err := service.DeleteAt(request.Context(), session.UserID, session.ID, groupID, expected); err != nil {
		writeDeviceGroupFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func (routes deviceGroupRoutes) readAssignedItems(writer http.ResponseWriter, request *http.Request) {
	groupID := chi.URLParam(request, "groupId")
	if !canonicalid.Valid(groupID) || request.URL.RawQuery != "" || request.URL.ForceQuery || !emptyBody(request) || headerPresent(request, "Authorization") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, _, _, ok := routes.readRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Assignments.ReadAssignedItems(request.Context(), session, groupID, routes.config.assignmentRuntimes, routes.config.ResponseBytes)
	if err != nil {
		writeDeviceGroupFailure(writer, err)
		return
	}
	if result.GroupID != groupID {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	routes.write(writer, http.StatusOK, result)
}

const endpointMembersIncompleteHeader = "BrewMDM-Endpoint-Members-Incomplete"
const directoryMembersIncompleteHeader = "BrewMDM-Directory-Members-Incomplete"

func (routes deviceGroupRoutes) writeCurrent(writer http.ResponseWriter, result groups.MutationResult) {
	encoded, err := json.Marshal(groups.CurrentDetail{Result: result})
	if err == nil && !routes.fitsResponse(encoded) && (len(result.EndpointMembers) > 0 || len(result.MDMDisplay) > 0) {
		// The route owns the final cap. Even if its service used a different
		// budget, never discard the required response to keep display data.
		result.MDMDisplay = nil
		result.EndpointMembers = nil
		result.EndpointMembersIncomplete = true
		encoded, err = json.Marshal(groups.CurrentDetail{Result: result})
	}
	if err == nil && !routes.fitsResponse(encoded) && len(result.DirectoryMembers) > 0 {
		result.DirectoryMembers = nil
		result.DirectoryMembersIncomplete = true
		encoded, err = json.Marshal(groups.CurrentDetail{Result: result})
	}
	if err != nil || !routes.fitsResponse(encoded) {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	if result.DirectoryMembersIncomplete {
		writer.Header().Set(directoryMembersIncompleteHeader, "true")
	}
	if result.EndpointMembersIncomplete {
		// A header still fits when the exact roster uses the entire body budget.
		writer.Header().Set(endpointMembersIncompleteHeader, "true")
	}
	writeDeviceGroupJSON(writer, http.StatusOK, encoded)
}

func (routes deviceGroupRoutes) readRevision(writer http.ResponseWriter, request *http.Request) {
	session, search, cursor, ok := routes.readRequest(writer, request)
	groupID, revision := chi.URLParam(request, "groupId"), chi.URLParam(request, "revision")
	if !ok {
		return
	}
	if search != "" || cursor != "" || !canonicalid.Valid(groupID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	parsed, err := parseStrictPositiveUint64(revision)
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := routes.config.Service.ReadRevision(request.Context(), session.UserID, session.ID, groupID, parsed)
	if err != nil {
		writeDeviceGroupFailure(writer, err)
		return
	}
	if result.GroupID != groupID || result.Revision != parsed {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	routes.write(writer, http.StatusOK, map[string]groups.Revision{"revision": result})
}

type deviceGroupMutation struct {
	name, key             string
	description           *string
	endpoints, enrolments []string
	expected              *uint64
}

func (routes deviceGroupRoutes) mutation(request *http.Request) (deviceGroupMutation, bool) {
	var input deviceGroupMutation
	if request.Body == nil {
		return input, false
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(routes.config.IngressBytes)+1)) // #nosec G115 -- route construction bounds IngressBytes below MaxInt64.
	if err != nil || uint64(len(raw)) > routes.config.IngressBytes {
		return input, false
	}
	fields, err := decodeStrictObject(raw, deviceGroupMutationSchema)
	if err != nil {
		return input, false
	}
	var ok bool
	input.name, ok = decodeJSONString(fields["name"])
	if !ok || !validDeviceGroupText(input.name, routes.config.NameUTF8Bytes) {
		return input, false
	}
	if rawDescription, present := fields["description"]; present {
		value, valid := decodeJSONString(rawDescription)
		if !valid || !validDeviceGroupText(value, routes.config.DescriptionUTF8Bytes) {
			return input, false
		}
		input.description = &value
	}
	input.endpoints, ok = decodeDeviceGroupIDs(fields["endpointIds"])
	if !ok {
		return input, false
	}
	if rawEnrolments, present := fields["enrolmentIds"]; present {
		input.enrolments, ok = decodeDeviceGroupIDs(rawEnrolments)
		if !ok {
			return input, false
		}
	}
	if uint64(len(input.endpoints))+uint64(len(input.enrolments)) > routes.config.MaximumTargets {
		return input, false
	}
	if rawExpected, present := fields["expectedRevision"]; present {
		var value uint64
		if json.Unmarshal(rawExpected, &value) != nil || value > maximumDeviceGroupExpectedRevision {
			return input, false
		}
		input.expected = &value
	}
	input.key, ok = exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	return input, ok
}

func decodeDeviceGroupIDs(raw json.RawMessage) ([]string, bool) {
	ids, ok := decodeJSONStringArray(raw)
	if !ok {
		return nil, false
	}
	return canonicalDeviceGroupIDs(ids)
}

func (routes deviceGroupRoutes) readRequest(writer http.ResponseWriter, request *http.Request) (auth.Session, string, string, bool) {
	if !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, "", "", false
	}
	origins := request.Header.Values("Origin")
	if len(origins) > 1 || len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, "", "", false
	}
	values := request.URL.Query()
	search, cursor := "", ""
	for key, values := range values {
		if (key != "search" && key != "cursor") || len(values) != 1 || !validDeviceGroupText(values[0], routes.config.CursorUTF8Bytes) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return auth.Session{}, "", "", false
		}
		if key == "search" {
			search = values[0]
		} else {
			cursor = values[0]
		}
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	return session, search, cursor, ok
}

func (routes deviceGroupRoutes) validPOST(request *http.Request) bool {
	return routes.browser.validSchemaRequest(request) && !headerPresent(request, "Content-Encoding")
}

func (routes deviceGroupRoutes) write(writer http.ResponseWriter, status int, value any) {
	encoded, err := json.Marshal(value)
	if err != nil || !routes.fitsResponse(encoded) {
		writeFailure(writer, FailureSet{Dependency: groups.ErrUnavailable})
		return
	}
	writeDeviceGroupJSON(writer, status, encoded)
}

func (routes deviceGroupRoutes) fitsResponse(encoded []byte) bool {
	return uint64(len(encoded))+1 <= routes.config.ResponseBytes
}

func writeDeviceGroupJSON(writer http.ResponseWriter, status int, encoded []byte) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write(append(encoded, '\n'))
}

func writeDeviceGroupFailure(writer http.ResponseWriter, err error) {
	if codeownership.WriteConflict(writer, err) {
		return
	}
	switch {
	case errors.Is(err, groups.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, groups.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, groups.ErrInvalid):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, groups.ErrStaleRevision):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "stale-group-revision", "cause": staleDeviceGroupRevisionMessage, "retryable": false})
	case errors.Is(err, groups.ErrGroupReceivesAgentRollout):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "group-in-use", "reason": "agent-rollout-enabled", "cause": "An automatic agent rollout adds new agents to this group. Choose another group in that rollout, or turn it off, before deleting this group.", "retryable": false, "requestId": ensureRequestID(writer)})
	case errors.Is(err, groups.ErrGroupEnrolmentHistory):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "group-in-use", "reason": "agent-enrolment-history", "cause": "A retained agent enrolment record refers to this group. Keep this group to preserve enrolment history, even if it has no members.", "retryable": false, "requestId": ensureRequestID(writer)})
	case errors.Is(err, groups.ErrGroupInUse):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "group-in-use", "cause": "Remove this group's assignments before deleting it. Some retained references can also prevent deletion.", "retryable": false, "requestId": ensureRequestID(writer)})
	case errors.Is(err, groups.ErrRuleTakesInAgentRollout):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "agent-rollout-target", "cause": "This rule takes in a group that an automatic agent rollout adds agents to, and a secret is delivered to this group or to one that uses it. Choose another group or change that rollout.", "retryable": false, "requestId": ensureRequestID(writer)})
	case errors.Is(err, groups.ErrConflict):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

func deviceGroupDigests(action, groupID string, mutation deviceGroupMutation, expectedRevision uint64) ([sha256.Size]byte, [sha256.Size]byte) {
	idempotency := sha256.Sum256([]byte("brewmdm.device-groups.idempotency/v1\x00" + action + "\x00" + mutation.key))
	var input bytes.Buffer
	input.WriteString("brewmdm.device-groups.request/v1\x00")
	input.WriteString(action)
	input.WriteByte(0)
	input.WriteString(groupID)
	input.WriteByte(0)
	input.WriteString(mutation.name)
	input.WriteByte(0)
	if mutation.description != nil {
		input.WriteString(*mutation.description)
	}
	input.WriteByte(0)
	for _, id := range mutation.endpoints {
		input.WriteString(id)
		input.WriteByte(0)
	}
	if mutation.enrolments != nil {
		input.WriteString("enrolment-ids\x00")
		for _, id := range mutation.enrolments {
			input.WriteString(id)
			input.WriteByte(0)
		}
	}
	if expectedRevision != 0 {
		input.WriteString("expected-revision\x00")
		input.WriteString(strconv.FormatUint(expectedRevision, 10))
		input.WriteByte(0)
	}
	return idempotency, sha256.Sum256(input.Bytes())
}

func canonicalDeviceGroupIDs(values []string) ([]string, bool) {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if !canonicalid.Valid(value) {
			return nil, false
		}
		if _, duplicate := seen[value]; duplicate {
			return nil, false
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	sort.Strings(result)
	return result, true
}

func validDeviceGroupText(value string, maximum uint64) bool {
	return value != "" && utf8.ValidString(value) && !strings.ContainsRune(value, '\x00') && uint64(len([]byte(value))) <= maximum
}

func decodeJSONStringArray(raw json.RawMessage) ([]string, bool) {
	var values []json.RawMessage
	if err := json.Unmarshal(raw, &values); err != nil {
		return nil, false
	}
	result := make([]string, 0, len(values))
	for _, value := range values {
		decoded, ok := decodeJSONString(value)
		if !ok {
			return nil, false
		}
		result = append(result, decoded)
	}
	return result, true
}

func parseStrictPositiveUint64(value string) (uint64, error) {
	if value == "" || strings.HasPrefix(value, "+") || strings.HasPrefix(value, "-") {
		return 0, errors.New("positive integer required")
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil || parsed == 0 || strconv.FormatUint(parsed, 10) != value {
		return 0, errors.New("canonical positive integer required")
	}
	return parsed, nil
}
