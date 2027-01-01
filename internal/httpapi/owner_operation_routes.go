package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	policyservice "github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// OwnerOperationService is the integration-owned projection and mutation
// boundary. Its implementation must prove fresh native-Owner authority inside
// the command transaction; this browser adapter never derives that authority.
type OwnerOperationService interface {
	Create(context.Context, auth.Session, OwnerOperationCreate) (OwnerOperationDetail, error)
	List(context.Context, auth.Session, OwnerOperationListFilter) (OwnerOperationList, error)
	Read(context.Context, auth.Session, string, OwnerOperationTargetListFilter) (OwnerOperationDetail, error)
	Cancel(context.Context, auth.Session, OwnerOperationCancel) (OwnerOperationDetail, error)
}

// OwnerOperationRoutesConfig receives bounds from the operation-limits owner.
// There are deliberately no HTTP fallback limits.
type OwnerOperationRoutesConfig struct {
	Sessions                 OwnerEnrollmentSessions
	Service                  OwnerOperationService
	ExpectedOrigin           string
	IngressBytes             uint64
	CursorUTF8Bytes          uint64
	PackageIdentityUTF8Bytes uint64
	MaximumTargets           uint64
	ResponseBytes            uint64
}

// OwnerOperationCreate and OwnerOperationCancel cross the adapter boundary
// only with fixed request digests; raw idempotency credentials never do.
type OwnerOperationCreate struct {
	Command            string
	Target             OwnerOperationPackage
	CaskUpgradePolicy  *protocol.HomebrewCaskUpgradePolicyV1
	TargetEndpointIDs  []string
	TargetGroup        *OwnerOperationGroupTarget
	IdempotencyDigest  endpoint.IdempotencyDigest
	RequestFingerprint endpoint.RequestFingerprint
}

type OwnerOperationGroupTarget struct {
	GroupID  string `json:"groupId"`
	Revision uint64 `json:"revision"`
}

type OwnerOperationCancel struct {
	OperationID        string
	IdempotencyDigest  endpoint.IdempotencyDigest
	RequestFingerprint endpoint.RequestFingerprint
}

// OwnerOperationListFilter is the closed query surface of the operations
// list. Present fields are combined with AND before the opaque cursor is
// applied by the store.
type OwnerOperationListFilter struct {
	State, EndpointID, Search, Sort, Direction, Cursor string
	From, To, CompletedBy                              *time.Time
}

type OwnerOperationTargetListFilter struct {
	Search, State, TerminalDisposition, Sort, Direction, Cursor string
}

type OwnerOperationPackage struct {
	Kind     string `json:"kind"`
	Identity string `json:"identity"`
}

type OwnerOperationCommand struct {
	Kind              string                                `json:"kind"`
	Target            OwnerOperationPackage                 `json:"target"`
	CaskUpgradePolicy *protocol.HomebrewCaskUpgradePolicyV1 `json:"caskUpgradePolicy,omitempty"`
}

// OwnerOperationTargetCounts is closed even when a count is zero. In
// particular authority revocation is distinct from execution failure.
type OwnerOperationTargetCounts struct {
	Queued                 int64 `json:"queued"`
	Offered                int64 `json:"offered"`
	Acknowledged           int64 `json:"acknowledged"`
	Running                int64 `json:"running"`
	Succeeded              int64 `json:"succeeded"`
	Failed                 int64 `json:"failed"`
	Cancelled              int64 `json:"cancelled"`
	Expired                int64 `json:"expired"`
	TargetAuthorityRevoked int64 `json:"targetAuthorityRevoked"`
}

type OwnerOperationSummary struct {
	SchemaVersion        int                                `json:"schemaVersion"`
	OperationID          string                             `json:"operationId"`
	Operation            OwnerOperationCommand              `json:"operation"`
	CreatedAt            int64                              `json:"createdAt"`
	Creator              protocol.OperationRequestCreatorV1 `json:"creator"`
	TargetSnapshotDigest string                             `json:"targetSnapshotDigest"`
	TargetGroup          *OwnerOperationGroupProvenance     `json:"targetGroup,omitempty"`
	Campaign             *OwnerOperationCampaignChild       `json:"campaign,omitempty"`
	State                string                             `json:"state"`
	TargetCounts         OwnerOperationTargetCounts         `json:"targetCounts"`
}

type OwnerOperationCampaignChild struct {
	CampaignID  string `json:"campaignId"`
	StageNumber uint64 `json:"stageNumber"`
	BatchNumber uint64 `json:"batchNumber"`
}

type OwnerOperationGroupProvenance struct {
	GroupID          string `json:"groupId"`
	Revision         uint64 `json:"revision"`
	Name             string `json:"name"`
	MembershipDigest string `json:"membershipDigest"`
	// SkippedTargets is the group members this action left out.
	SkippedTargets []targetplatform.Skipped `json:"skippedTargets,omitempty"`
}

type OwnerOperationOutputManifest struct {
	Disposition   string `json:"disposition"`
	ChunkCount    int64  `json:"chunkCount"`
	RedactedBytes int64  `json:"redactedBytes"`
	Truncated     bool   `json:"truncated"`
	Digest        string `json:"digest"`
}

type OwnerOperationOutputSummary struct {
	StdoutCategories []string `json:"stdoutCategories"`
	StderrCategories []string `json:"stderrCategories"`
	Termination      string   `json:"termination"`
}

// OwnerOperationTransitionEvidence records when the control plane recorded a target transition.
type OwnerOperationTransitionEvidence struct {
	At     int64  `json:"at"`
	Source string `json:"source"`
}

const (
	operationQueueEvidenceSource      = "queue-record"
	operationAcceptanceEvidenceSource = "agent-acknowledgement"
	operationTerminalEvidenceSource   = "terminal-record"
)

// OwnerOperationTarget reports server-recorded evidence, not inventory observations.
type OwnerOperationTarget struct {
	FailureCause         *command.FailureCause             `json:"failureCause,omitempty"`
	EndpointName         string                            `json:"endpointName,omitempty"`
	EndpointID           string                            `json:"endpointId"`
	State                string                            `json:"state"`
	AttemptCount         int64                             `json:"attemptCount"`
	InitialQueueEvidence *OwnerOperationTransitionEvidence `json:"initialQueueEvidence,omitempty"`
	AcceptanceEvidence   *OwnerOperationTransitionEvidence `json:"acceptanceEvidence,omitempty"`
	TerminalEvidence     *OwnerOperationTransitionEvidence `json:"terminalEvidence,omitempty"`
	OfferBlockReason     *string                           `json:"offerBlockReason,omitempty"`
	TerminalDisposition  *string                           `json:"terminalDisposition"`
	OutputManifest       *OwnerOperationOutputManifest     `json:"outputManifest"`
	OutputSummary        *OwnerOperationOutputSummary      `json:"outputSummary"`
}

type OwnerOperationDetail struct {
	FailureGroups []command.FailureGroup `json:"failureGroups,omitempty"`
	OwnerOperationSummary
	Targets    []OwnerOperationTarget     `json:"targets"`
	NextCursor *string                    `json:"nextCursor"`
	LeftOut    []policyservice.LeftOutMac `json:"leftOut,omitempty"`
}

type OwnerOperationList struct {
	ClosedTaps    []command.ClosedTap     `json:"closedTaps,omitempty"`
	SchemaVersion int                     `json:"schemaVersion"`
	Items         []OwnerOperationSummary `json:"items"`
	NextCursor    *string                 `json:"nextCursor"`
}

var (
	ErrOwnerOperationForbidden = errors.New("owner operation is forbidden")
	ErrOwnerOperationNotFound  = errors.New("owner operation is not found")
	ErrOwnerOperationConflict  = errors.New("owner operation conflicts")
	// ErrOwnerOperationVersionCeiling is the conflict an operator can act on: a
	// signed version ceiling does not admit the package for some target.
	ErrOwnerOperationVersionCeiling = errors.New("a version ceiling holds the package back")
	ErrOwnerOperationInvalid        = errors.New("owner operation is invalid")
)

func MountOwnerOperationRoutes(router chi.Router, config OwnerOperationRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) ||
		!validOwnerOperationBound(config.IngressBytes) || !validOwnerOperationBound(config.CursorUTF8Bytes) ||
		!validOwnerOperationBound(config.PackageIdentityUTF8Bytes) || !validOwnerOperationBound(config.MaximumTargets) || !validOwnerOperationBound(config.ResponseBytes) {
		return errors.New("complete Owner operation route dependencies and limits are required")
	}
	routes := ownerOperationRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/operations", agentOperation{authz.OperationsRead, routes.list})
	router.Method(http.MethodPost, "/api/v1/operations", agentOperation{authz.OperationsCreate, routes.create})
	router.Method(http.MethodGet, "/api/v1/operations/{operationId}", agentOperation{authz.OperationsRead, routes.read})
	router.Method(http.MethodPost, "/api/v1/operations/{operationId}/cancel", agentOperation{authz.OperationsCancel, routes.cancel})
	return nil
}

func validOwnerOperationBound(value uint64) bool { return value != 0 && value < uint64(math.MaxInt64) }

type ownerOperationRoutes struct {
	config  OwnerOperationRoutesConfig
	browser ownerEnrollmentRoutes
}

var ownerOperationCreateSchema = strictObject{fields: map[string]strictRule{
	"schemaVersion":     {kind: strictNumber},
	"operation":         {kind: strictObjectKind, object: strictObject{fields: map[string]strictRule{"kind": {kind: strictString}, "target": {kind: strictObjectKind, object: strictObject{fields: map[string]strictRule{"kind": {kind: strictString}, "identity": {kind: strictString}}, required: required("kind", "identity")}}, "caskUpgradePolicy": {kind: strictString}}, required: required("kind", "target")}},
	"targetEndpointIds": {kind: strictStringArray},
	"targetGroup":       {kind: strictObjectKind, object: strictObject{fields: map[string]strictRule{"groupId": {kind: strictString}, "revision": {kind: strictNumber}}, required: required("groupId", "revision")}},
}, required: required("schemaVersion", "operation")}

func (routes ownerOperationRoutes) create(writer http.ResponseWriter, request *http.Request) {
	if !routes.validPOST(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.strictBody(writer, request)
	if !ok {
		return
	}
	input, ok := routes.decodeCreate(fields)
	key, keyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !ok || !keyOK {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	input.IdempotencyDigest, input.RequestFingerprint = ownerOperationDigests("create", key, input.Command, input.Target, input.CaskUpgradePolicy, input.TargetEndpointIDs, input.TargetGroup, "")
	detail, err := routes.config.Service.Create(request.Context(), session, input)
	if err != nil {
		writeOwnerOperationFailure(writer, err)
		return
	}
	if !routes.validDetail(detail) {
		writeFailure(writer, FailureSet{Dependency: errInvalidRequest})
		return
	}
	routes.writeBoundedJSON(writer, http.StatusCreated, map[string]OwnerOperationDetail{"operation": detail})
}

func (routes ownerOperationRoutes) list(writer http.ResponseWriter, request *http.Request) {
	session, filter, ok := routes.authorizeGET(writer, request, true)
	if !ok {
		return
	}
	if wantsMatchingCSV(request) {
		writeMatchingCSV(writer, request, "operations", filter.Cursor, routes.config.ResponseBytes, operationCSVColumns, func(cursor string) (matchingPage[OwnerOperationSummary], error) {
			filter.Cursor = cursor
			page, err := routes.config.Service.List(request.Context(), session, filter)
			if err == nil && !routes.validList(page) {
				err = errInvalidRequest
			}
			return matchingPage[OwnerOperationSummary]{items: page.Items, next: page.NextCursor}, err
		}, writeOwnerOperationFailure)
		return
	}
	result, err := routes.config.Service.List(request.Context(), session, filter)
	if err != nil {
		writeOwnerOperationFailure(writer, err)
		return
	}
	if !routes.validList(result) {
		writeFailure(writer, FailureSet{Dependency: errInvalidRequest})
		return
	}
	routes.writeBoundedJSON(writer, http.StatusOK, result)
}

func (routes ownerOperationRoutes) read(writer http.ResponseWriter, request *http.Request) {
	session, filter, ok := routes.authorizeGET(writer, request, false)
	if !ok {
		return
	}
	operationID := chi.URLParam(request, "operationId")
	if filter != (OwnerOperationListFilter{}) || !canonicalid.Valid(operationID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	targets, ok := routes.targetListFilter(request)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	detail, err := routes.config.Service.Read(request.Context(), session, operationID, targets)
	if err != nil {
		writeOwnerOperationFailure(writer, err)
		return
	}
	if !routes.validDetail(detail) || detail.OperationID != operationID {
		writeFailure(writer, FailureSet{Dependency: errInvalidRequest})
		return
	}
	routes.writeBoundedJSON(writer, http.StatusOK, map[string]OwnerOperationDetail{"operation": detail})
}

func (routes ownerOperationRoutes) cancel(writer http.ResponseWriter, request *http.Request) {
	if !routes.validPOST(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, ok := routes.strictBody(writer, request); !ok {
		return
	}
	operationID := chi.URLParam(request, "operationId")
	key, keyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !canonicalid.Valid(operationID) || !keyOK {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	idempotencyDigest, fingerprint := ownerOperationDigests("cancel", key, "", OwnerOperationPackage{}, nil, nil, nil, operationID)
	detail, err := routes.config.Service.Cancel(request.Context(), session, OwnerOperationCancel{OperationID: operationID, IdempotencyDigest: idempotencyDigest, RequestFingerprint: fingerprint})
	if err != nil {
		writeOwnerOperationFailure(writer, err)
		return
	}
	if !routes.validDetail(detail) || detail.OperationID != operationID {
		writeFailure(writer, FailureSet{Dependency: errInvalidRequest})
		return
	}
	routes.writeBoundedJSON(writer, http.StatusOK, map[string]OwnerOperationDetail{"operation": detail})
}

func (routes ownerOperationRoutes) strictBody(writer http.ResponseWriter, request *http.Request) (map[string]json.RawMessage, bool) {
	if request.Body == nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return nil, false
	}
	if routes.config.IngressBytes >= uint64(math.MaxInt64) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return nil, false
	}
	maximum := int64(routes.config.IngressBytes)
	raw, err := io.ReadAll(io.LimitReader(request.Body, maximum+1))
	if err != nil || uint64(len(raw)) > routes.config.IngressBytes {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return nil, false
	}
	schema := ownerOperationCreateSchema
	if chi.URLParam(request, "operationId") != "" {
		schema = emptyObject
	}
	fields, err := decodeStrictObject(raw, schema)
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return nil, false
	}
	return fields, true
}

func (routes ownerOperationRoutes) validPOST(request *http.Request) bool {
	return routes.browser.validSchemaRequest(request) && !headerPresent(request, "Content-Encoding")
}

func (routes ownerOperationRoutes) authorizeGET(writer http.ResponseWriter, request *http.Request, permitFilters bool) (auth.Session, OwnerOperationListFilter, bool) {
	if !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, OwnerOperationListFilter{}, false
	}
	origins := request.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, OwnerOperationListFilter{}, false
	}
	filter := OwnerOperationListFilter{}
	if permitFilters {
		var ok bool
		filter, ok = routes.listFilter(request, true)
		if !ok {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return auth.Session{}, OwnerOperationListFilter{}, false
		}
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	return session, filter, ok
}

func (routes ownerOperationRoutes) listFilter(request *http.Request, permit bool) (OwnerOperationListFilter, bool) {
	if request == nil {
		return OwnerOperationListFilter{}, false
	}
	values := request.URL.Query()
	if len(values) == 0 {
		return OwnerOperationListFilter{}, true
	}
	if !permit {
		return OwnerOperationListFilter{}, false
	}
	filter := OwnerOperationListFilter{}
	for key, entries := range values {
		if len(entries) != 1 || entries[0] == "" || !utf8.ValidString(entries[0]) {
			return OwnerOperationListFilter{}, false
		}
		value := entries[0]
		switch key {
		case "state":
			if value != "active" && value != "cancelled" && value != "terminal" && value != "completed-with-failures" {
				return OwnerOperationListFilter{}, false
			}
			filter.State = value
		case "endpointId":
			if !canonicalid.Valid(value) {
				return OwnerOperationListFilter{}, false
			}
			filter.EndpointID = value
		case "from", "to", "completedBy":
			parsed, err := time.Parse(time.RFC3339, value)
			if err != nil {
				return OwnerOperationListFilter{}, false
			}
			parsed = parsed.UTC()
			switch key {
			case "completedBy":
				filter.CompletedBy = &parsed
			case "from":
				filter.From = &parsed
			case "to":
				filter.To = &parsed
			}
		case "search":
			if uint64(len([]byte(value))) > routes.config.PackageIdentityUTF8Bytes {
				return OwnerOperationListFilter{}, false
			}
			filter.Search = value
		case "sort":
			filter.Sort = value
		case "direction":
			filter.Direction = value
		case "cursor":
			if uint64(len([]byte(value))) > routes.config.CursorUTF8Bytes {
				return OwnerOperationListFilter{}, false
			}
			filter.Cursor = value
		default:
			return OwnerOperationListFilter{}, false
		}
	}
	if filter.CompletedBy != nil && (filter.CompletedBy.IsZero() || filter.State != "completed-with-failures") {
		return OwnerOperationListFilter{}, false
	}
	if filter.From != nil && filter.To != nil && !filter.From.Before(*filter.To) {
		return OwnerOperationListFilter{}, false
	}
	if (filter.Sort == "") != (filter.Direction == "") || (filter.Sort != "" && (filter.Sort != "createdAt" && filter.Sort != "packageIdentity" || filter.Direction != "asc" && filter.Direction != "desc")) {
		return OwnerOperationListFilter{}, false
	}
	return filter, true
}

func (routes ownerOperationRoutes) targetListFilter(request *http.Request) (OwnerOperationTargetListFilter, bool) {
	if request == nil {
		return OwnerOperationTargetListFilter{}, false
	}
	values := request.URL.Query()
	filter := OwnerOperationTargetListFilter{}
	for key, entries := range values {
		if len(entries) != 1 || entries[0] == "" || !utf8.ValidString(entries[0]) || strings.ContainsRune(entries[0], '\x00') || uint64(len([]byte(entries[0]))) > routes.config.CursorUTF8Bytes {
			return OwnerOperationTargetListFilter{}, false
		}
		switch key {
		case "search":
			if strings.TrimSpace(entries[0]) == "" {
				return OwnerOperationTargetListFilter{}, false
			}
			filter.Search = entries[0]
		case "state":
			if !validOwnerOperationTargetState(entries[0]) {
				return OwnerOperationTargetListFilter{}, false
			}
			filter.State = entries[0]
		case "terminalDisposition":
			if !validOwnerOperationTerminalDisposition(entries[0]) {
				return OwnerOperationTargetListFilter{}, false
			}
			filter.TerminalDisposition = entries[0]
		case "sort":
			filter.Sort = entries[0]
		case "direction":
			filter.Direction = entries[0]
		case "cursor":
			filter.Cursor = entries[0]
		default:
			return OwnerOperationTargetListFilter{}, false
		}
	}
	if (filter.Sort == "") != (filter.Direction == "") || (filter.Sort != "" && (filter.Sort != "endpointId" || filter.Direction != "asc" && filter.Direction != "desc")) {
		return OwnerOperationTargetListFilter{}, false
	}
	return filter, true
}

func validOwnerOperationTargetState(value string) bool {
	switch value {
	case "queued", "offered", "acknowledged", "running", "succeeded", "failed", "cancelled", "expired", "target-authority-revoked":
		return true
	}
	return false
}

func (routes ownerOperationRoutes) decodeCreate(fields map[string]json.RawMessage) (OwnerOperationCreate, bool) {
	schemaVersion, ok := decodeOwnerOperationInteger(fields["schemaVersion"])
	if !ok || schemaVersion != 1 {
		return OwnerOperationCreate{}, false
	}
	operation, err := decodeStrictObject(fields["operation"], ownerOperationCreateSchema.fields["operation"].object)
	if err != nil {
		return OwnerOperationCreate{}, false
	}
	kind, kindOK := decodeJSONString(operation["kind"])
	targetFields, err := decodeStrictObject(operation["target"], ownerOperationCreateSchema.fields["operation"].object.fields["target"].object)
	if err != nil {
		return OwnerOperationCreate{}, false
	}
	packageKind, packageOK := decodeJSONString(targetFields["kind"])
	identity, identityOK := decodeJSONString(targetFields["identity"])
	var caskUpgradePolicy *protocol.HomebrewCaskUpgradePolicyV1
	if raw, present := operation["caskUpgradePolicy"]; present {
		value, valueOK := decodeJSONString(raw)
		if !valueOK {
			return OwnerOperationCreate{}, false
		}
		policy := protocol.HomebrewCaskUpgradePolicyV1(value)
		caskUpgradePolicy = &policy
	}
	_, hasEndpointIDs := fields["targetEndpointIds"]
	_, hasGroup := fields["targetGroup"]
	if hasEndpointIDs == hasGroup {
		return OwnerOperationCreate{}, false
	}
	var targetIDs []string
	var targetGroup *OwnerOperationGroupTarget
	if hasEndpointIDs {
		if err := json.Unmarshal(fields["targetEndpointIds"], &targetIDs); err != nil || len(targetIDs) == 0 || uint64(len(targetIDs)) > routes.config.MaximumTargets {
			return OwnerOperationCreate{}, false
		}
		seen := make(map[string]struct{}, len(targetIDs))
		for _, endpointID := range targetIDs {
			if !canonicalid.Valid(endpointID) {
				return OwnerOperationCreate{}, false
			}
			if _, duplicate := seen[endpointID]; duplicate {
				return OwnerOperationCreate{}, false
			}
			seen[endpointID] = struct{}{}
		}
		sort.Strings(targetIDs)
	} else {
		groupFields, err := decodeStrictObject(fields["targetGroup"], ownerOperationCreateSchema.fields["targetGroup"].object)
		if err != nil {
			return OwnerOperationCreate{}, false
		}
		groupID, groupOK := decodeJSONString(groupFields["groupId"])
		revision, revisionOK := decodeOwnerOperationInteger(groupFields["revision"])
		if !groupOK || !canonicalid.Valid(groupID) || !revisionOK || revision <= 0 {
			return OwnerOperationCreate{}, false
		}
		targetGroup = &OwnerOperationGroupTarget{GroupID: groupID, Revision: uint64(revision)}
	}
	target := OwnerOperationPackage{Kind: packageKind, Identity: identity}
	if !kindOK || !packageOK || !identityOK || !validOwnerOperationCommandWithCaskUpgradePolicy(kind, target, caskUpgradePolicy, routes.config.PackageIdentityUTF8Bytes) {
		return OwnerOperationCreate{}, false
	}
	return OwnerOperationCreate{Command: kind, Target: target, CaskUpgradePolicy: caskUpgradePolicy, TargetEndpointIDs: targetIDs, TargetGroup: targetGroup}, true
}

func decodeOwnerOperationInteger(raw json.RawMessage) (int64, bool) {
	var value json.Number
	if len(raw) == 0 || json.Unmarshal(raw, &value) != nil {
		return 0, false
	}
	integer, err := value.Int64()
	return integer, err == nil
}

func validOwnerOperationCommandWithCaskUpgradePolicy(command string, target OwnerOperationPackage, caskUpgradePolicy *protocol.HomebrewCaskUpgradePolicyV1, maximumIdentity uint64) bool {
	if !utf8.ValidString(target.Identity) || target.Identity == "" || uint64(len(target.Identity)) > maximumIdentity {
		return false
	}
	for _, character := range target.Identity {
		if character <= 0x1f || (character >= 0x7f && character <= 0x9f) {
			return false
		}
	}
	if target.Kind == "cask" {
		return command == "homebrew-uninstall" && caskUpgradePolicy == nil || command == "homebrew-upgrade" && caskUpgradePolicy != nil && (*caskUpgradePolicy == protocol.HomebrewCaskUpgradePolicyV1SkipSelfUpdating || *caskUpgradePolicy == protocol.HomebrewCaskUpgradePolicyV1IncludeSelfUpdating)
	}
	return caskUpgradePolicy == nil && target.Kind == "formula" && (command == "homebrew-install" || command == "homebrew-upgrade" || command == "homebrew-uninstall")
}

func ownerOperationDigests(action, key, command string, target OwnerOperationPackage, caskUpgradePolicy *protocol.HomebrewCaskUpgradePolicyV1, endpointIDs []string, group *OwnerOperationGroupTarget, operationID string) (endpoint.IdempotencyDigest, endpoint.RequestFingerprint) {
	idempotency := sha256.Sum256([]byte("brewmdm.owner-operation.idempotency/v1\x00" + key))
	var request bytes.Buffer
	request.WriteString("brewmdm.owner-operation.")
	request.WriteString(action)
	request.WriteString("/v1\x00")
	request.WriteString(command)
	request.WriteByte(0)
	request.WriteString(target.Kind)
	request.WriteByte(0)
	request.WriteString(target.Identity)
	request.WriteByte(0)
	if caskUpgradePolicy != nil {
		request.WriteString("cask-upgrade-policy")
		request.WriteByte(0)
		request.WriteString(string(*caskUpgradePolicy))
		request.WriteByte(0)
	}
	for _, endpointID := range endpointIDs {
		request.WriteString(endpointID)
		request.WriteByte(0)
	}
	if group != nil {
		request.WriteString(group.GroupID)
		request.WriteByte(0)
		request.WriteString(strconv.FormatUint(group.Revision, 10))
		request.WriteByte(0)
	}
	request.WriteString(operationID)
	fingerprint := sha256.Sum256(request.Bytes())
	return endpoint.IdempotencyDigest(idempotency[:]), endpoint.RequestFingerprint(fingerprint[:])
}

func (routes ownerOperationRoutes) validList(value OwnerOperationList) bool {
	if value.SchemaVersion != 1 || (value.NextCursor != nil && (*value.NextCursor == "" || !utf8.ValidString(*value.NextCursor) || uint64(len(*value.NextCursor)) > routes.config.CursorUTF8Bytes)) {
		return false
	}
	for _, tap := range value.ClosedTaps {
		if !canonicalid.Valid(tap.OperationID) || !canonicalid.Valid(tap.EndpointID) || tap.TapName == "" || tap.Reason != "requester-ended" {
			return false
		}
	}
	for _, item := range value.Items {
		if !validOwnerOperationSummary(item) {
			return false
		}
	}
	return true
}

func (routes ownerOperationRoutes) validDetail(value OwnerOperationDetail) bool {
	return validOwnerOperationDetail(value) && (value.NextCursor == nil || uint64(len([]byte(*value.NextCursor))) <= routes.config.CursorUTF8Bytes)
}

func (routes ownerOperationRoutes) writeBoundedJSON(writer http.ResponseWriter, status int, value any) {
	encoded, err := json.Marshal(value)
	if err != nil || uint64(len(encoded)+1) > routes.config.ResponseBytes {
		writeFailure(writer, FailureSet{Dependency: command.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write(append(encoded, '\n'))
}

func validOwnerOperationDetail(value OwnerOperationDetail) bool {
	if !validOwnerOperationSummary(value.OwnerOperationSummary) || value.NextCursor != nil && (*value.NextCursor == "" || !utf8.ValidString(*value.NextCursor)) {
		return false
	}
	remaining := value.TargetCounts.Failed
	for _, group := range value.FailureGroups {
		if group.Count <= 0 || group.Count > remaining || !validOperationFailureCause(group.FailureCause) {
			return false
		}
		remaining -= group.Count
	}
	if len(value.FailureGroups) > 0 && remaining != 0 {
		return false
	}
	seen := make(map[string]struct{}, len(value.Targets))
	for _, target := range value.Targets {
		if !validOwnerOperationTarget(target) {
			return false
		}
		if _, duplicate := seen[target.EndpointID]; duplicate {
			return false
		}
		seen[target.EndpointID] = struct{}{}
	}
	return true
}

func validOwnerOperationSummary(value OwnerOperationSummary) bool {
	return value.SchemaVersion == 1 && canonicalid.Valid(value.OperationID) && protocol.ValidOperationRequestCreatorV1(value.Creator) && value.CreatedAt > 0 && canonicalOwnerOperationDigest(value.TargetSnapshotDigest) && validOwnerOperationGroup(value.TargetGroup) && validOwnerOperationCampaign(value.Campaign) &&
		validOwnerOperationCommandWithCaskUpgradePolicy(value.Operation.Kind, value.Operation.Target, value.Operation.CaskUpgradePolicy, math.MaxUint64) && (value.State == "active" || value.State == "cancelled" || value.State == "terminal") && validOwnerOperationCounts(value.TargetCounts)
}

func validOwnerOperationGroup(value *OwnerOperationGroupProvenance) bool {
	return value == nil || canonicalid.Valid(value.GroupID) && value.Revision > 0 && value.Name != "" && utf8.ValidString(value.Name) && canonicalOwnerOperationDigest(value.MembershipDigest)
}

func validOwnerOperationCampaign(value *OwnerOperationCampaignChild) bool {
	return value == nil || canonicalid.Valid(value.CampaignID) && value.StageNumber > 0 && value.BatchNumber > 0
}

func validOwnerOperationCounts(value OwnerOperationTargetCounts) bool {
	return value.Queued >= 0 && value.Offered >= 0 && value.Acknowledged >= 0 && value.Running >= 0 && value.Succeeded >= 0 && value.Failed >= 0 && value.Cancelled >= 0 && value.Expired >= 0 && value.TargetAuthorityRevoked >= 0
}

func validOperationFailureCause(cause command.FailureCause) bool {
	if cause.Platform != "linux" && cause.Platform != "macos" {
		return false
	}
	switch cause.Outcome {
	case "target-authority-changed", "policy-refresh-unavailable", "authoritative-state-unavailable", "mirror-admission-refused", "mirror-admission-unavailable", "report-construction-or-reservation-unavailable":
		return true
	default:
		return validContainmentReceiptOutcome(protocol.HomebrewContainmentOutcomeV1(cause.Outcome)) || validOwnerOperationTerminalDisposition(cause.Outcome)
	}
}

func validOwnerOperationTarget(value OwnerOperationTarget) bool {
	if value.FailureCause != nil && (value.State != "failed" || !validOperationFailureCause(*value.FailureCause)) {
		return false
	}
	if !canonicalid.Valid(value.EndpointID) || value.AttemptCount < 0 {
		return false
	}
	terminal := value.State == "succeeded" || value.State == "failed" || value.State == "cancelled" || value.State == "expired" || value.State == "target-authority-revoked"
	if reason := value.OfferBlockReason; reason != nil {
		if (value.State != "queued" && value.State != "offered" && value.State != "acknowledged") || (*reason != "missing-bottle" && *reason != "policy-unavailable") {
			return false
		}
	}
	if !terminal && (value.TerminalDisposition != nil || value.OutputManifest != nil || value.OutputSummary != nil || value.TerminalEvidence != nil) {
		return false
	}
	if !validOwnerOperationEvidence(value.InitialQueueEvidence, operationQueueEvidenceSource) ||
		!validOwnerOperationEvidence(value.AcceptanceEvidence, operationAcceptanceEvidenceSource) ||
		!validOwnerOperationEvidence(value.TerminalEvidence, operationTerminalEvidenceSource) ||
		(value.AcceptanceEvidence != nil && (value.State == "queued" || value.State == "offered")) {
		return false
	}
	if terminal && value.TerminalDisposition == nil {
		return false
	}
	if value.TerminalDisposition != nil && !validOwnerOperationTerminalDisposition(*value.TerminalDisposition) {
		return false
	}
	if value.OutputManifest != nil && !validOwnerOperationManifest(*value.OutputManifest) {
		return false
	}
	if value.OutputSummary != nil && !validOwnerOperationSummaryOutput(*value.OutputSummary) {
		return false
	}
	if value.OutputManifest == nil && value.OutputSummary != nil || value.OutputManifest != nil && ((value.OutputManifest.Disposition == "not-captured") != (value.OutputSummary == nil)) {
		return false
	}
	switch value.State {
	case "queued", "offered", "acknowledged", "running", "succeeded", "failed", "cancelled", "expired", "target-authority-revoked":
		return true
	default:
		return false
	}
}

func validOwnerOperationEvidence(value *OwnerOperationTransitionEvidence, source string) bool {
	return value == nil || (value.At >= 0 && value.Source == source)
}

func validOwnerOperationTerminalDisposition(value string) bool {
	switch value {
	case "succeeded", "failed", "authority-revoked", "requester-ended", "authority-revoked-postcondition-unavailable",
		"cancelled", "expired", "attempts-exhausted", "policy-changed", "policy-unavailable":
		return true
	default:
		return false
	}
}

func validOwnerOperationManifest(value OwnerOperationOutputManifest) bool {
	return (value.Disposition == "not-captured" || value.Disposition == "captured" || value.Disposition == "truncated") && value.ChunkCount >= 0 && value.RedactedBytes >= 0 && canonicalOwnerOperationDigest(value.Digest)
}

func validOwnerOperationSummaryOutput(value OwnerOperationOutputSummary) bool {
	_, err := protocol.HashOperationV1(protocol.OperationOutputSummaryV1{
		OperationBaseV1:  protocol.OperationBaseV1{SchemaID: protocol.OperationOutputSummaryV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		StdoutCategories: value.StdoutCategories,
		StderrCategories: value.StderrCategories,
		Termination:      value.Termination,
	})
	return err == nil
}

func canonicalOwnerOperationDigest(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && base64.RawURLEncoding.EncodeToString(decoded) == value
}

func writeOwnerOperationFailure(writer http.ResponseWriter, err error) {
	switch {
	case writePolicyKeyLost(writer, err):
	case errors.Is(err, ErrOwnerOperationInvalid):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, ErrOwnerOperationForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, ErrOwnerOperationNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, command.ErrLinuxBottle):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "missing-bottle", "cause": "There is no current Linux bottle for this formula and device architecture."})
	case errors.Is(err, ErrOwnerOperationVersionCeiling):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{
			"error": "version-ceiling",
			"cause": "A version ceiling holds this package, or a formula Homebrew would move with it, back on at least one target, or its newest available version cannot be proven to be within the ceiling. No target was started.",
		})
	case errors.Is(err, ErrOwnerOperationConflict):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
