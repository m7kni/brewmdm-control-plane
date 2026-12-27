package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/schedule"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type OperationScheduleService interface {
	Create(context.Context, schedule.CreateInput) (schedule.Schedule, error)
	List(context.Context, schedule.ListInput) (schedule.Page, error)
	Read(context.Context, auth.Session, string) (schedule.Schedule, error)
	Cancel(context.Context, auth.Session, string, string) (schedule.Schedule, error)
}

type OperationScheduleRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        OperationScheduleService
	ExpectedOrigin string
	IngressBytes   uint64
	Limits         schedule.Limits
}

func MountOperationScheduleRoutes(router chi.Router, config OperationScheduleRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) ||
		!validOperationScheduleBound(config.IngressBytes) || !validOperationScheduleLimits(config.Limits) {
		return errors.New("complete operation-schedule route dependencies and limits are required")
	}
	routes := operationScheduleRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/operation-schedules", agentOperation{authz.OperationsRead, routes.list})
	router.Method(http.MethodPost, "/api/v1/operation-schedules", agentOperation{authz.OperationsCreate, routes.create})
	router.Method(http.MethodGet, "/api/v1/operation-schedules/{scheduleId}", agentOperation{authz.OperationsRead, routes.read})
	router.Method(http.MethodPost, "/api/v1/operation-schedules/{scheduleId}/cancel", agentOperation{authz.OperationsCancel, routes.cancel})
	return nil
}

func validOperationScheduleBound(value uint64) bool {
	return value > 0 && value < uint64(math.MaxInt64)
}

func validOperationScheduleLimits(limits schedule.Limits) bool {
	for _, value := range []uint64{limits.PageItems, limits.CursorUTF8Bytes, limits.ResponseBytes, limits.MaximumTargets, limits.MaximumLeadSeconds, limits.MaximumWindowSeconds} {
		if !validOperationScheduleBound(value) {
			return false
		}
	}
	maximumDurationSeconds := uint64(math.MaxInt64 / int64(time.Second))
	return limits.MaximumLeadSeconds <= maximumDurationSeconds && limits.MaximumWindowSeconds <= maximumDurationSeconds
}

type operationScheduleRoutes struct {
	config  OperationScheduleRoutesConfig
	browser ownerEnrollmentRoutes
}

var operationScheduleCreateSchema = strictObject{fields: map[string]strictRule{
	"schemaVersion": {kind: strictNumber},
	"operation": {kind: strictObjectKind, object: strictObject{fields: map[string]strictRule{
		"kind": {kind: strictString}, "target": {kind: strictObjectKind, object: strictObject{fields: map[string]strictRule{
			"kind": {kind: strictString}, "identity": {kind: strictString},
		}, required: required("kind", "identity")}},
		"caskUpgradePolicy": {kind: strictString},
	}, required: required("kind", "target")}},
	"targetEndpointIds": {kind: strictStringArray},
	"targetGroup": {kind: strictObjectKind, object: strictObject{fields: map[string]strictRule{
		"groupId": {kind: strictString}, "revision": {kind: strictNumber},
	}, required: required("groupId", "revision")}},
	"notBefore": {kind: strictString},
	"notAfter":  {kind: strictString},
}, required: required("schemaVersion", "operation", "notBefore", "notAfter")}

func (routes operationScheduleRoutes) create(writer http.ResponseWriter, request *http.Request) {
	if !routes.validPOST(request) {
		writeFailure(writer, FailureSet{Schema: schedule.ErrInvalid})
		return
	}
	fields, ok := routes.strictBody(request, operationScheduleCreateSchema)
	key, keyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !ok || !keyOK || uint64(len(key)) > routes.config.Limits.CursorUTF8Bytes {
		writeFailure(writer, FailureSet{Schema: schedule.ErrInvalid})
		return
	}
	input, ok := routes.decodeCreate(fields)
	if !ok {
		writeFailure(writer, FailureSet{Schema: schedule.ErrInvalid})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	input.Session, input.IdempotencyKey = session, key
	result, err := routes.config.Service.Create(request.Context(), input)
	if err != nil {
		writeOperationScheduleFailure(writer, err)
		return
	}
	if !routes.validCreated(result, input) {
		writeFailure(writer, FailureSet{Dependency: schedule.ErrUnavailable})
		return
	}
	routes.write(writer, http.StatusCreated, map[string]schedule.Schedule{"schedule": result})
}

func (routes operationScheduleRoutes) list(writer http.ResponseWriter, request *http.Request) {
	input, ok := routes.listInput(request)
	if !ok || !routes.validGET(request) {
		writeFailure(writer, FailureSet{Schema: schedule.ErrInvalid})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	input.Session = session
	result, err := routes.config.Service.List(request.Context(), input)
	if err != nil {
		writeOperationScheduleFailure(writer, err)
		return
	}
	if !routes.validPage(result) {
		writeFailure(writer, FailureSet{Dependency: schedule.ErrUnavailable})
		return
	}
	routes.write(writer, http.StatusOK, result)
}

func (routes operationScheduleRoutes) read(writer http.ResponseWriter, request *http.Request) {
	if !routes.validGET(request) || len(request.URL.Query()) != 0 {
		writeFailure(writer, FailureSet{Schema: schedule.ErrInvalid})
		return
	}
	scheduleID := chi.URLParam(request, "scheduleId")
	if !canonicalid.Valid(scheduleID) {
		writeFailure(writer, FailureSet{Schema: schedule.ErrInvalid})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.Read(request.Context(), session, scheduleID)
	if err != nil {
		writeOperationScheduleFailure(writer, err)
		return
	}
	if !routes.validSchedule(result, true) || result.ID != scheduleID {
		writeFailure(writer, FailureSet{Dependency: schedule.ErrUnavailable})
		return
	}
	routes.write(writer, http.StatusOK, map[string]schedule.Schedule{"schedule": result})
}

func (routes operationScheduleRoutes) cancel(writer http.ResponseWriter, request *http.Request) {
	if !routes.validPOST(request) {
		writeFailure(writer, FailureSet{Schema: schedule.ErrInvalid})
		return
	}
	if _, ok := routes.strictBody(request, emptyObject); !ok {
		writeFailure(writer, FailureSet{Schema: schedule.ErrInvalid})
		return
	}
	scheduleID := chi.URLParam(request, "scheduleId")
	key, keyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !canonicalid.Valid(scheduleID) || !keyOK || uint64(len(key)) > routes.config.Limits.CursorUTF8Bytes {
		writeFailure(writer, FailureSet{Schema: schedule.ErrInvalid})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.Cancel(request.Context(), session, scheduleID, key)
	if err != nil {
		writeOperationScheduleFailure(writer, err)
		return
	}
	if !routes.validSchedule(result, true) || result.ID != scheduleID {
		writeFailure(writer, FailureSet{Dependency: schedule.ErrUnavailable})
		return
	}
	routes.write(writer, http.StatusOK, map[string]schedule.Schedule{"schedule": result})
}

func (routes operationScheduleRoutes) validPOST(request *http.Request) bool {
	return routes.browser.validSchemaRequest(request) && !headerPresent(request, "Content-Encoding")
}

func (routes operationScheduleRoutes) validGET(request *http.Request) bool {
	if !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		return false
	}
	origins := request.Header.Values("Origin")
	return len(origins) <= 1 && (len(origins) == 0 || origins[0] == routes.config.ExpectedOrigin)
}

func (routes operationScheduleRoutes) strictBody(request *http.Request, schema strictObject) (map[string]json.RawMessage, bool) {
	if request.Body == nil {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(routes.config.IngressBytes)+1)) // #nosec G115 -- route construction bounds IngressBytes below MaxInt64.
	if err != nil || uint64(len(raw)) > routes.config.IngressBytes {
		return nil, false
	}
	fields, err := decodeStrictObject(raw, schema)
	return fields, err == nil
}

func (routes operationScheduleRoutes) decodeCreate(fields map[string]json.RawMessage) (schedule.CreateInput, bool) {
	version, ok := decodeOwnerOperationInteger(fields["schemaVersion"])
	if !ok || version != 1 {
		return schedule.CreateInput{}, false
	}
	operationFields, err := decodeStrictObject(fields["operation"], operationScheduleCreateSchema.fields["operation"].object)
	if err != nil {
		return schedule.CreateInput{}, false
	}
	command, commandOK := decodeJSONString(operationFields["kind"])
	targetFields, err := decodeStrictObject(operationFields["target"], operationScheduleCreateSchema.fields["operation"].object.fields["target"].object)
	if err != nil {
		return schedule.CreateInput{}, false
	}
	packageKind, kindOK := decodeJSONString(targetFields["kind"])
	identity, identityOK := decodeJSONString(targetFields["identity"])
	var caskUpgradePolicy *protocol.HomebrewCaskUpgradePolicyV1
	if raw, present := operationFields["caskUpgradePolicy"]; present {
		value, ok := decodeJSONString(raw)
		if !ok {
			return schedule.CreateInput{}, false
		}
		policy := protocol.HomebrewCaskUpgradePolicyV1(value)
		caskUpgradePolicy = &policy
	}
	operation, commandOK := decodeScheduleOperation(command, packageKind, commandOK)
	target := protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1(packageKind), Identity: identity}
	if !commandOK || !kindOK || !identityOK || !validOwnerOperationCommandWithCaskUpgradePolicy(command, OwnerOperationPackage{Kind: packageKind, Identity: identity}, caskUpgradePolicy, math.MaxUint64) {
		return schedule.CreateInput{}, false
	}
	notBefore, beforeOK := decodeUTCInstant(fields["notBefore"])
	notAfter, afterOK := decodeUTCInstant(fields["notAfter"])
	if !beforeOK || !afterOK || !notBefore.Before(notAfter) {
		return schedule.CreateInput{}, false
	}
	_, hasIDs := fields["targetEndpointIds"]
	_, hasGroup := fields["targetGroup"]
	if hasIDs == hasGroup {
		return schedule.CreateInput{}, false
	}
	selector := schedule.TargetSelector{}
	if hasIDs {
		ids, ok := decodeJSONStringArray(fields["targetEndpointIds"])
		if !ok || len(ids) == 0 || uint64(len(ids)) > routes.config.Limits.MaximumTargets {
			return schedule.CreateInput{}, false
		}
		selector.EndpointIDs, ok = canonicalOperationScheduleIDs(ids)
		if !ok {
			return schedule.CreateInput{}, false
		}
	} else {
		groupFields, err := decodeStrictObject(fields["targetGroup"], operationScheduleCreateSchema.fields["targetGroup"].object)
		if err != nil {
			return schedule.CreateInput{}, false
		}
		groupID, groupOK := decodeJSONString(groupFields["groupId"])
		revision, revisionOK := decodeOwnerOperationInteger(groupFields["revision"])
		if !groupOK || !canonicalid.Valid(groupID) || !revisionOK || revision <= 0 {
			return schedule.CreateInput{}, false
		}
		selector.GroupID, selector.GroupRevision = groupID, uint64(revision)
	}
	return schedule.CreateInput{Operation: operation, Target: target, CaskUpgradePolicy: caskUpgradePolicy, Selector: selector, NotBefore: notBefore, NotAfter: notAfter}, true
}

func decodeScheduleOperation(command, packageKind string, valid bool) (protocol.HomebrewPolicyOperationV1, bool) {
	if !valid {
		return "", false
	}
	switch command {
	case "homebrew-install":
		return protocol.HomebrewPolicyOperationV1Install, packageKind == "formula"
	case "homebrew-upgrade":
		return protocol.HomebrewPolicyOperationV1Upgrade, packageKind == "formula" || packageKind == "cask"
	case "homebrew-uninstall":
		return protocol.HomebrewPolicyOperationV1Uninstall, packageKind == "formula" || packageKind == "cask"
	default:
		return "", false
	}
}

func decodeUTCInstant(raw json.RawMessage) (time.Time, bool) {
	value, ok := decodeJSONString(raw)
	if !ok {
		return time.Time{}, false
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, false
	}
	_, offset := parsed.Zone()
	return parsed.UTC(), offset == 0
}

func canonicalOperationScheduleIDs(values []string) ([]string, bool) {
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

func (routes operationScheduleRoutes) listInput(request *http.Request) (schedule.ListInput, bool) {
	input := schedule.ListInput{}
	for key, values := range request.URL.Query() {
		if len(values) != 1 || values[0] == "" || !validOperationScheduleText(values[0], routes.config.Limits.CursorUTF8Bytes) {
			return schedule.ListInput{}, false
		}
		value := values[0]
		switch key {
		case "search":
			input.Search = value
		case "state":
			if !validOperationScheduleState(value) {
				return schedule.ListInput{}, false
			}
			input.State = value
		case "sort":
			input.Sort = schedule.ListSort(value)
		case "direction":
			input.Direction = schedule.SortDirection(value)
		case "cursor":
			input.Cursor = value
		default:
			return schedule.ListInput{}, false
		}
	}
	if (input.Sort == "") != (input.Direction == "") || !validOperationScheduleOrder(input.Sort, input.Direction) {
		return schedule.ListInput{}, false
	}
	return input, true
}

func validOperationScheduleText(value string, maximum uint64) bool {
	return utf8.ValidString(value) && !strings.ContainsRune(value, '\x00') && uint64(len(value)) <= maximum
}

func validOperationScheduleState(value string) bool {
	switch value {
	case "pending", "materialized", "failed", "cancelled", "expired":
		return true
	default:
		return false
	}
}

func validOperationScheduleOrder(sortKey schedule.ListSort, direction schedule.SortDirection) bool {
	if sortKey == "" && direction == "" {
		return true
	}
	switch sortKey {
	case schedule.ListSortNotBefore, schedule.ListSortCreatedAt, schedule.ListSortPackageIdentity, schedule.ListSortState:
	default:
		return false
	}
	return direction == schedule.SortAscending || direction == schedule.SortDescending
}

func (routes operationScheduleRoutes) validCreated(result schedule.Schedule, input schedule.CreateInput) bool {
	if !routes.validSchedule(result, true) || result.CreatorUserID != input.Session.UserID || result.Operation != string(input.Operation) || result.PackageKind != string(input.Target.Kind) || result.PackageIdentity != input.Target.Identity || result.CaskUpgradePolicy != input.CaskUpgradePolicy && (result.CaskUpgradePolicy == nil || input.CaskUpgradePolicy == nil || *result.CaskUpgradePolicy != *input.CaskUpgradePolicy) || !result.NotBefore.Equal(input.NotBefore) || !result.NotAfter.Equal(input.NotAfter) {
		return false
	}
	if len(input.Selector.EndpointIDs) > 0 {
		if result.Group != nil {
			return false
		}
		if result.Replayed && result.State != "pending" {
			// The receipt binds the full original selector. Only erased members
			// may be absent from the current saved list.
			for _, id := range result.EndpointIDs {
				i := sort.SearchStrings(input.Selector.EndpointIDs, id)
				if i == len(input.Selector.EndpointIDs) || input.Selector.EndpointIDs[i] != id {
					return false
				}
			}
			return true
		}
		return equalStrings(result.EndpointIDs, input.Selector.EndpointIDs)
	}
	return result.Group != nil && result.Group.GroupID == input.Selector.GroupID && result.Group.Revision == input.Selector.GroupRevision
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func (routes operationScheduleRoutes) validPage(page schedule.Page) bool {
	if uint64(len(page.Items)) > routes.config.Limits.PageItems || page.NextCursor != nil && (*page.NextCursor == "" || !validOperationScheduleText(*page.NextCursor, routes.config.Limits.CursorUTF8Bytes)) {
		return false
	}
	for _, item := range page.Items {
		if !routes.validSummary(item) {
			return false
		}
	}
	return true
}

func (routes operationScheduleRoutes) validSchedule(value schedule.Schedule, requireTargets bool) bool {
	if !routes.validSummary(schedule.ScheduleSummary{
		ID: value.ID, CreatorUserID: value.CreatorUserID, Operation: value.Operation, PackageKind: value.PackageKind,
		PackageIdentity: value.PackageIdentity, CaskUpgradePolicy: value.CaskUpgradePolicy, TargetCount: uint64(len(value.EndpointIDs)), Group: value.Group,
		NotBefore: value.NotBefore, NotAfter: value.NotAfter, State: value.State, OperationID: value.OperationID, CampaignID: value.CampaignID,
		TerminalReason: value.TerminalReason, CreatedAt: value.CreatedAt, TerminalAt: value.TerminalAt,
		DeferredByWindowID: value.DeferredByWindowID, DeferredByWindowName: value.DeferredByWindowName,
		DeferredUntil: value.DeferredUntil, DeferralReason: value.DeferralReason,
	}) {
		return false
	}
	if requireTargets && value.EndpointIDs == nil {
		return false
	}
	ids, ok := canonicalOperationScheduleIDs(value.EndpointIDs)
	return ok && equalStrings(ids, value.EndpointIDs)
}

func (routes operationScheduleRoutes) validSummary(value schedule.ScheduleSummary) bool {
	if !canonicalid.Valid(value.ID) || !canonicalid.Valid(value.CreatorUserID) || (value.State == "pending" && value.TargetCount == 0) || value.TargetCount > routes.config.Limits.MaximumTargets ||
		!value.NotBefore.Before(value.NotAfter) || !operationScheduleUTC(value.NotBefore) || !operationScheduleUTC(value.NotAfter) || !operationScheduleUTC(value.CreatedAt) ||
		value.Operation != "install" && value.Operation != "upgrade" && value.Operation != "uninstall" {
		return false
	}
	if _, ok := decodeScheduleOperation("homebrew-"+value.Operation, value.PackageKind, true); !ok || !validOwnerOperationCommandWithCaskUpgradePolicy("homebrew-"+value.Operation, OwnerOperationPackage{Kind: value.PackageKind, Identity: value.PackageIdentity}, value.CaskUpgradePolicy, math.MaxUint64) || !validOperationScheduleGroup(value.Group) {
		return false
	}
	if value.OperationID != nil && !canonicalid.Valid(*value.OperationID) || value.CampaignID != nil && !canonicalid.Valid(*value.CampaignID) {
		return false
	}
	// A schedule that ran started one operation or one campaign. No other did.
	if started := value.OperationID != nil || value.CampaignID != nil; started != (value.State == "materialized") || value.OperationID != nil && value.CampaignID != nil {
		return false
	}
	if value.TerminalAt != nil && !operationScheduleUTC(*value.TerminalAt) {
		return false
	}
	deferred := value.DeferredByWindowID != nil || value.DeferredByWindowName != nil || value.DeferredUntil != nil || value.DeferralReason != nil
	if deferred {
		if value.State != "pending" || value.DeferredByWindowID == nil || value.DeferredByWindowName == nil || value.DeferredUntil == nil || value.DeferralReason == nil ||
			!canonicalid.Valid(*value.DeferredByWindowID) || !validOperationScheduleText(*value.DeferredByWindowName, 120) || !operationScheduleUTC(*value.DeferredUntil) || !value.DeferredUntil.Equal(value.NotBefore) ||
			(*value.DeferralReason != "window-blocked" && *value.DeferralReason != "device-timezone-unavailable") {
			return false
		}
	}
	switch value.State {
	case "pending":
		return value.TerminalReason == nil && value.TerminalAt == nil
	case "materialized":
		return value.TerminalReason == nil && value.TerminalAt != nil
	case "failed":
		return value.TerminalReason != nil && (*value.TerminalReason == "creator-authority-unavailable" || *value.TerminalReason == "materialization-conflict") && value.TerminalAt != nil
	case "cancelled":
		return value.TerminalReason != nil && *value.TerminalReason == "cancelled" && value.TerminalAt != nil
	case "expired":
		return value.TerminalReason != nil && *value.TerminalReason == "window-expired" && value.TerminalAt != nil
	default:
		return false
	}
}

func operationScheduleUTC(value time.Time) bool {
	if value.IsZero() {
		return false
	}
	_, offset := value.Zone()
	return offset == 0
}

func validOperationScheduleGroup(value *schedule.GroupProvenance) bool {
	if value == nil {
		return true
	}
	digest, err := base64.RawURLEncoding.DecodeString(value.MembershipDigest)
	return canonicalid.Valid(value.GroupID) && value.Revision > 0 && value.Name != "" && utf8.ValidString(value.Name) && !strings.ContainsRune(value.Name, '\x00') && err == nil && len(digest) == sha256.Size && base64.RawURLEncoding.EncodeToString(digest) == value.MembershipDigest
}

func (routes operationScheduleRoutes) write(writer http.ResponseWriter, status int, value any) {
	encoded, err := json.Marshal(value)
	if err != nil || uint64(len(encoded)) > routes.config.Limits.ResponseBytes {
		writeFailure(writer, FailureSet{Dependency: schedule.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write(encoded)
}

func writeOperationScheduleFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, schedule.ErrInvalid):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, schedule.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, schedule.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, schedule.ErrConflict):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
