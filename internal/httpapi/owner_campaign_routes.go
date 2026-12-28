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
	"net/url"
	"sort"
	"strconv"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	operationcampaign "github.com/m7kni/brewmdm-control-plane/internal/campaign"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type OwnerCampaignSummary struct {
	CampaignID   string                `json:"campaignId"`
	State        string                `json:"state"`
	Operation    OwnerOperationCommand `json:"operation"`
	CurrentStage int64                 `json:"currentStage"`
	StageCount   int64                 `json:"stageCount"`
	CreatedAt    int64                 `json:"createdAt"`
}

type OwnerCampaignList struct {
	Items      []OwnerCampaignSummary `json:"items"`
	NextCursor *string                `json:"nextCursor"`
}

type OwnerCampaignService interface {
	List(context.Context, auth.Session, string, uint64) (OwnerCampaignList, error)
	Create(context.Context, auth.Session, OwnerCampaignCreate) (OwnerCampaignDetail, error)
	Read(context.Context, auth.Session, string) (OwnerCampaignDetail, error)
	Promote(context.Context, auth.Session, OwnerCampaignMutation) (OwnerCampaignDetail, error)
	Cancel(context.Context, auth.Session, OwnerCampaignMutation) (OwnerCampaignDetail, error)
	StopRemaining(context.Context, auth.Session, OwnerCampaignMutation) (OwnerCampaignDetail, error)
}

type OwnerCampaignRoutesConfig struct {
	PageItems                uint64
	Sessions                 OwnerEnrollmentSessions
	Service                  OwnerCampaignService
	ExpectedOrigin           string
	IngressBytes             uint64
	PackageIdentityUTF8Bytes uint64
	MaximumTargets           uint64
	MaximumStages            uint64
	ResponseBytes            uint64
}

// NewOwnerCampaignRoutesConfig sets the limits that the server runs with.
func NewOwnerCampaignRoutesConfig(sessions OwnerEnrollmentSessions, service OwnerCampaignService, origin string, limits adminapi.Limits) OwnerCampaignRoutesConfig {
	return OwnerCampaignRoutesConfig{
		PageItems: limits.PageItems, Sessions: sessions, Service: service, ExpectedOrigin: origin,
		// The devices go in one request, so it may be as large as the response that
		// lists them.
		IngressBytes: limits.ResponseBytes, PackageIdentityUTF8Bytes: protocol.OperationCommandPackageIdentityUtf8Bytes,
		MaximumTargets: operationcampaign.MaximumTargets(), MaximumStages: protocol.OperationCampaignV1MaximumStages,
		ResponseBytes: limits.ResponseBytes,
	}
}

type OwnerCampaignCreate struct {
	Command                    string
	Target                     OwnerOperationPackage
	CaskUpgradePolicy          *protocol.HomebrewCaskUpgradePolicyV1
	TargetEndpointIDs          []string
	TargetGroup                *OwnerOperationGroupTarget
	CumulativeStageBasisPoints []uint64
	IdempotencyDigest          endpoint.IdempotencyDigest
	RequestFingerprint         endpoint.RequestFingerprint
}

type OwnerCampaignMutation struct {
	CampaignID         string
	IdempotencyDigest  endpoint.IdempotencyDigest
	RequestFingerprint endpoint.RequestFingerprint
}

type OwnerCampaignStage struct {
	Number                uint64 `json:"number"`
	CumulativeBasisPoints uint64 `json:"cumulativeBasisPoints"`
	StartTarget           uint64 `json:"startTarget"`
	EndTarget             uint64 `json:"endTarget"`
}

type OwnerCampaignTarget struct {
	EndpointID  string `json:"endpointId"`
	Ordinal     uint64 `json:"ordinal"`
	StageNumber uint64 `json:"stageNumber"`
}

type OwnerCampaignChild struct {
	State        string                     `json:"state"`
	TargetCounts OwnerOperationTargetCounts `json:"targetCounts"`
	StageNumber  uint64                     `json:"stageNumber"`
	BatchNumber  uint64                     `json:"batchNumber"`
	OperationID  string                     `json:"operationId"`
}

type OwnerCampaignTargetCounts struct {
	Pending                uint64 `json:"pending"`
	Queued                 uint64 `json:"queued"`
	Offered                uint64 `json:"offered"`
	Acknowledged           uint64 `json:"acknowledged"`
	Running                uint64 `json:"running"`
	Succeeded              uint64 `json:"succeeded"`
	Failed                 uint64 `json:"failed"`
	Cancelled              uint64 `json:"cancelled"`
	Expired                uint64 `json:"expired"`
	TargetAuthorityRevoked uint64 `json:"targetAuthorityRevoked"`
}

type OwnerCampaignDetail struct {
	filtered      bool                           // A stage can have no visible targets in a scoped read.
	SchemaVersion int                            `json:"schemaVersion"`
	CampaignID    string                         `json:"campaignId"`
	State         string                         `json:"state"`
	Operation     OwnerOperationCommand          `json:"operation"`
	CurrentStage  uint64                         `json:"currentStage"`
	Stages        []OwnerCampaignStage           `json:"stages"`
	Targets       []OwnerCampaignTarget          `json:"targets"`
	Children      []OwnerCampaignChild           `json:"children"`
	TargetCounts  OwnerCampaignTargetCounts      `json:"targetCounts"`
	TargetGroup   *OwnerOperationGroupProvenance `json:"targetGroup,omitempty"`
	CreatedAt     int64                          `json:"createdAt"`
	UpdatedAt     int64                          `json:"updatedAt"`
	LeftOut       []policy.LeftOutMac            `json:"leftOut,omitempty"`
}

var (
	ErrOwnerCampaignForbidden = errors.New("owner campaign is forbidden")
	ErrOwnerCampaignNotFound  = errors.New("owner campaign is not found")
	ErrOwnerCampaignConflict  = errors.New("owner campaign conflicts")
	ErrOwnerCampaignInvalid   = errors.New("owner campaign is invalid")
)

func MountOwnerCampaignRoutes(router chi.Router, config OwnerCampaignRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) ||
		!validOwnerOperationBound(config.IngressBytes) || !validOwnerOperationBound(config.PackageIdentityUTF8Bytes) ||
		!validOwnerOperationBound(config.MaximumTargets) || !validOwnerOperationBound(config.MaximumStages) ||
		!validOwnerOperationBound(config.ResponseBytes) {
		return errors.New("complete Owner campaign route dependencies and limits are required")
	}
	if config.PageItems == 0 {
		limits, err := adminapi.LimitsV1()
		if err != nil {
			return err
		}
		config.PageItems = limits.PageItems
	}
	routes := ownerCampaignRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/operation-campaigns", agentOperation{authz.OperationsRead, routes.list})
	router.Method(http.MethodPost, "/api/v1/operation-campaigns", agentOperation{authz.OperationsCreate, routes.create})
	router.Method(http.MethodGet, "/api/v1/operation-campaigns/{campaignId}", agentOperation{authz.OperationsRead, routes.read})
	router.Method(http.MethodPost, "/api/v1/operation-campaigns/{campaignId}/promote", agentOperation{authz.OperationsCreate, routes.promote})
	router.Method(http.MethodPost, "/api/v1/operation-campaigns/{campaignId}/cancel", agentOperation{authz.OperationsCancel, routes.cancel})
	router.Method(http.MethodPost, "/api/v1/operation-campaigns/{campaignId}/stop-remaining", agentOperation{authz.OperationsCancel, routes.stopRemaining})
	return nil
}

type ownerCampaignRoutes struct {
	config  OwnerCampaignRoutesConfig
	browser ownerEnrollmentRoutes
}

var ownerCampaignCreateSchema = strictObject{fields: map[string]strictRule{
	"schemaVersion": {kind: strictNumber},
	"operation": {kind: strictObjectKind, object: strictObject{fields: map[string]strictRule{
		"kind": {kind: strictString},
		"target": {kind: strictObjectKind, object: strictObject{fields: map[string]strictRule{
			"kind": {kind: strictString}, "identity": {kind: strictString},
		}, required: required("kind", "identity")}},
		"caskUpgradePolicy": {kind: strictString},
	}, required: required("kind", "target")}},
	"targetEndpointIds":          {kind: strictStringArray},
	"targetGroup":                {kind: strictObjectKind, object: strictObject{fields: map[string]strictRule{"groupId": {kind: strictString}, "revision": {kind: strictNumber}}, required: required("groupId", "revision")}},
	"cumulativeStageBasisPoints": {kind: strictNumberArray},
}, required: required("schemaVersion", "operation", "cumulativeStageBasisPoints")}

func (routes ownerCampaignRoutes) create(writer http.ResponseWriter, request *http.Request) {
	if !routes.validPOST(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := routes.strictBody(writer, request, ownerCampaignCreateSchema)
	if !ok {
		return
	}
	input, ok := routes.decodeCreate(fields)
	key, keyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !ok || !keyOK || !validAgentIdempotencyKey(key) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	input.IdempotencyDigest, input.RequestFingerprint = ownerCampaignDigests("create", key, input, "")
	detail, err := routes.config.Service.Create(request.Context(), session, input)
	if err != nil {
		writeOwnerCampaignFailure(writer, err)
		return
	}
	if !routes.validDetail(detail) {
		writeFailure(writer, FailureSet{Dependency: command.ErrUnavailable})
		return
	}
	routes.writeBoundedJSON(writer, http.StatusCreated, map[string]OwnerCampaignDetail{"campaign": detail})
}

func (routes ownerCampaignRoutes) list(writer http.ResponseWriter, request *http.Request) {
	query, err := url.ParseQuery(request.URL.RawQuery)
	cursor := query.Get("cursor")
	if err != nil || !routes.validGET(request) || len(query) > 0 && (len(query) != 1 || len(query["cursor"]) != 1 || !canonicalid.Valid(cursor)) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	page, err := routes.config.Service.List(request.Context(), session, cursor, routes.config.PageItems)
	if err != nil {
		writeOwnerCampaignFailure(writer, err)
		return
	}
	routes.writeBoundedJSON(writer, http.StatusOK, page)
}

func (routes ownerCampaignRoutes) read(writer http.ResponseWriter, request *http.Request) {
	campaignID := chi.URLParam(request, "campaignId")
	if !canonicalid.Valid(campaignID) || request.URL.RawQuery != "" || !routes.validGET(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	detail, err := routes.config.Service.Read(request.Context(), session, campaignID)
	if err != nil {
		writeOwnerCampaignFailure(writer, err)
		return
	}
	if detail.CampaignID != campaignID || !routes.validDetail(detail) {
		writeFailure(writer, FailureSet{Dependency: command.ErrUnavailable})
		return
	}
	routes.writeBoundedJSON(writer, http.StatusOK, map[string]OwnerCampaignDetail{"campaign": detail})
}

func (routes ownerCampaignRoutes) promote(writer http.ResponseWriter, request *http.Request) {
	routes.mutate(writer, request, "promote", routes.config.Service.Promote)
}

func (routes ownerCampaignRoutes) cancel(writer http.ResponseWriter, request *http.Request) {
	routes.mutate(writer, request, "cancel", routes.config.Service.Cancel)
}

func (routes ownerCampaignRoutes) stopRemaining(writer http.ResponseWriter, request *http.Request) {
	routes.mutate(writer, request, "stop-remaining", routes.config.Service.StopRemaining)
}

func (routes ownerCampaignRoutes) mutate(writer http.ResponseWriter, request *http.Request, action string, mutation func(context.Context, auth.Session, OwnerCampaignMutation) (OwnerCampaignDetail, error)) {
	if !routes.validPOST(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, ok := routes.strictBody(writer, request, emptyObject); !ok {
		return
	}
	campaignID := chi.URLParam(request, "campaignId")
	key, keyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !canonicalid.Valid(campaignID) || !keyOK || !validAgentIdempotencyKey(key) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	idempotency, fingerprint := ownerCampaignDigests(action, key, OwnerCampaignCreate{}, campaignID)
	detail, err := mutation(request.Context(), session, OwnerCampaignMutation{CampaignID: campaignID, IdempotencyDigest: idempotency, RequestFingerprint: fingerprint})
	if err != nil {
		writeOwnerCampaignFailure(writer, err)
		return
	}
	if detail.CampaignID != campaignID || !routes.validDetail(detail) {
		writeFailure(writer, FailureSet{Dependency: command.ErrUnavailable})
		return
	}
	routes.writeBoundedJSON(writer, http.StatusOK, map[string]OwnerCampaignDetail{"campaign": detail})
}

func (routes ownerCampaignRoutes) strictBody(writer http.ResponseWriter, request *http.Request, schema strictObject) (map[string]json.RawMessage, bool) {
	if request.Body == nil || routes.config.IngressBytes >= uint64(math.MaxInt64) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(routes.config.IngressBytes)+1))
	if err != nil || uint64(len(raw)) > routes.config.IngressBytes {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return nil, false
	}
	fields, err := decodeStrictObject(raw, schema)
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return nil, false
	}
	return fields, true
}

func (routes ownerCampaignRoutes) validPOST(request *http.Request) bool {
	return routes.browser.validSchemaRequest(request) && !headerPresent(request, "Content-Encoding")
}

func (routes ownerCampaignRoutes) validGET(request *http.Request) bool {
	if request == nil || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") ||
		!ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Type") ||
		headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		return false
	}
	origins := request.Header.Values("Origin")
	return len(origins) <= 1 && (len(origins) == 0 || origins[0] == routes.config.ExpectedOrigin)
}

func (routes ownerCampaignRoutes) decodeCreate(fields map[string]json.RawMessage) (OwnerCampaignCreate, bool) {
	version, ok := decodeOwnerOperationInteger(fields["schemaVersion"])
	if !ok || version < 0 || uint64(version) != protocol.OperationCampaignV1FormatVersion {
		return OwnerCampaignCreate{}, false
	}
	operationFields, err := decodeStrictObject(fields["operation"], ownerCampaignCreateSchema.fields["operation"].object)
	if err != nil {
		return OwnerCampaignCreate{}, false
	}
	commandKind, commandOK := decodeJSONString(operationFields["kind"])
	targetFields, err := decodeStrictObject(operationFields["target"], ownerCampaignCreateSchema.fields["operation"].object.fields["target"].object)
	if err != nil {
		return OwnerCampaignCreate{}, false
	}
	packageKind, kindOK := decodeJSONString(targetFields["kind"])
	identity, identityOK := decodeJSONString(targetFields["identity"])
	var caskUpgradePolicy *protocol.HomebrewCaskUpgradePolicyV1
	if raw, present := operationFields["caskUpgradePolicy"]; present {
		value, valueOK := decodeJSONString(raw)
		if !valueOK {
			return OwnerCampaignCreate{}, false
		}
		policy := protocol.HomebrewCaskUpgradePolicyV1(value)
		caskUpgradePolicy = &policy
	}
	target := OwnerOperationPackage{Kind: packageKind, Identity: identity}
	if !commandOK || !kindOK || !identityOK || !validOwnerOperationCommandWithCaskUpgradePolicy(commandKind, target, caskUpgradePolicy, routes.config.PackageIdentityUTF8Bytes) {
		return OwnerCampaignCreate{}, false
	}
	_, hasEndpointIDs := fields["targetEndpointIds"]
	_, hasGroup := fields["targetGroup"]
	if hasEndpointIDs == hasGroup {
		return OwnerCampaignCreate{}, false
	}
	result := OwnerCampaignCreate{Command: commandKind, Target: target, CaskUpgradePolicy: caskUpgradePolicy}
	if hasEndpointIDs {
		if json.Unmarshal(fields["targetEndpointIds"], &result.TargetEndpointIDs) != nil || len(result.TargetEndpointIDs) == 0 || uint64(len(result.TargetEndpointIDs)) > routes.config.MaximumTargets {
			return OwnerCampaignCreate{}, false
		}
		seen := make(map[string]struct{}, len(result.TargetEndpointIDs))
		for _, endpointID := range result.TargetEndpointIDs {
			if !canonicalid.Valid(endpointID) {
				return OwnerCampaignCreate{}, false
			}
			if _, duplicate := seen[endpointID]; duplicate {
				return OwnerCampaignCreate{}, false
			}
			seen[endpointID] = struct{}{}
		}
		sort.Strings(result.TargetEndpointIDs)
	} else {
		groupFields, err := decodeStrictObject(fields["targetGroup"], ownerCampaignCreateSchema.fields["targetGroup"].object)
		if err != nil {
			return OwnerCampaignCreate{}, false
		}
		groupID, groupOK := decodeJSONString(groupFields["groupId"])
		revision, revisionOK := decodeOwnerOperationInteger(groupFields["revision"])
		if !groupOK || !canonicalid.Valid(groupID) || !revisionOK || revision <= 0 {
			return OwnerCampaignCreate{}, false
		}
		result.TargetGroup = &OwnerOperationGroupTarget{GroupID: groupID, Revision: uint64(revision)}
	}
	var boundaries []json.Number
	if json.Unmarshal(fields["cumulativeStageBasisPoints"], &boundaries) != nil || len(boundaries) == 0 || uint64(len(boundaries)) > routes.config.MaximumStages {
		return OwnerCampaignCreate{}, false
	}
	result.CumulativeStageBasisPoints = make([]uint64, 0, len(boundaries))
	for _, boundary := range boundaries {
		value, err := strconv.ParseUint(string(boundary), 10, 64)
		if err != nil || value == 0 || value > protocol.OperationCampaignV1StagedRatioBasisPointsDenominator {
			return OwnerCampaignCreate{}, false
		}
		result.CumulativeStageBasisPoints = append(result.CumulativeStageBasisPoints, value)
	}
	return result, true
}

func ownerCampaignDigests(action, key string, input OwnerCampaignCreate, campaignID string) (endpoint.IdempotencyDigest, endpoint.RequestFingerprint) {
	idempotency := sha256.Sum256([]byte("brewmdm.owner-operation-campaign.idempotency/v1\x00" + key))
	var request bytes.Buffer
	request.WriteString("brewmdm.owner-operation-campaign.")
	request.WriteString(action)
	request.WriteString("/v1\x00")
	request.WriteString(input.Command)
	request.WriteByte(0)
	request.WriteString(input.Target.Kind)
	request.WriteByte(0)
	request.WriteString(input.Target.Identity)
	request.WriteByte(0)
	if input.CaskUpgradePolicy != nil {
		request.WriteString("cask-upgrade-policy")
		request.WriteByte(0)
		request.WriteString(string(*input.CaskUpgradePolicy))
		request.WriteByte(0)
	}
	for _, endpointID := range input.TargetEndpointIDs {
		request.WriteString(endpointID)
		request.WriteByte(0)
	}
	if input.TargetGroup != nil {
		request.WriteString(input.TargetGroup.GroupID)
		request.WriteByte(0)
		request.WriteString(strconv.FormatUint(input.TargetGroup.Revision, 10))
		request.WriteByte(0)
	}
	for _, boundary := range input.CumulativeStageBasisPoints {
		request.WriteString(strconv.FormatUint(boundary, 10))
		request.WriteByte(0)
	}
	request.WriteString(campaignID)
	fingerprint := sha256.Sum256(request.Bytes())
	return endpoint.IdempotencyDigest(idempotency[:]), endpoint.RequestFingerprint(fingerprint[:])
}

func (routes ownerCampaignRoutes) validDetail(value OwnerCampaignDetail) bool {
	if value.SchemaVersion < 0 || uint64(value.SchemaVersion) != protocol.OperationCampaignV1FormatVersion || !canonicalid.Valid(value.CampaignID) ||
		!validOwnerCampaignState(value.State) || !validOwnerOperationCommandWithCaskUpgradePolicy(value.Operation.Kind, value.Operation.Target, value.Operation.CaskUpgradePolicy, routes.config.PackageIdentityUTF8Bytes) ||
		value.CurrentStage == 0 || value.CurrentStage > uint64(len(value.Stages)) || len(value.Stages) == 0 || uint64(len(value.Stages)) > routes.config.MaximumStages ||
		value.Targets == nil || uint64(len(value.Targets)) > routes.config.MaximumTargets || value.CreatedAt < 0 || value.UpdatedAt < value.CreatedAt {
		return false
	}
	for index, stage := range value.Stages {
		if stage.Number != uint64(index+1) || stage.CumulativeBasisPoints == 0 || stage.CumulativeBasisPoints > protocol.OperationCampaignV1StagedRatioBasisPointsDenominator ||
			stage.StartTarget > stage.EndTarget || (!value.filtered && stage.StartTarget == stage.EndTarget) || index > 0 && stage.StartTarget != value.Stages[index-1].EndTarget {
			return false
		}
	}
	last := value.Stages[len(value.Stages)-1]
	terminal := value.State == "completed" || value.State == "cancelled"
	if last.CumulativeBasisPoints != protocol.OperationCampaignV1StagedRatioBasisPointsDenominator || value.Stages[0].StartTarget != 0 || last.EndTarget > routes.config.MaximumTargets || (!terminal && last.EndTarget != uint64(len(value.Targets))) {
		return false
	}
	for ordinal, target := range value.Targets {
		if !canonicalid.Valid(target.EndpointID) || target.StageNumber == 0 || target.StageNumber > uint64(len(value.Stages)) {
			return false
		}
		stage := value.Stages[target.StageNumber-1]
		if target.Ordinal < stage.StartTarget || target.Ordinal >= stage.EndTarget || (ordinal > 0 && target.Ordinal <= value.Targets[ordinal-1].Ordinal) {
			return false
		}
	}
	for _, child := range value.Children {
		if child.StageNumber == 0 || child.StageNumber > uint64(len(value.Stages)) || child.BatchNumber == 0 || !canonicalid.Valid(child.OperationID) ||
			(child.State != "active" && child.State != "terminal" && child.State != "cancelled") || !validOwnerOperationCounts(child.TargetCounts) {
			return false
		}
	}
	counts := value.TargetCounts
	total := counts.Pending + counts.Queued + counts.Offered + counts.Acknowledged + counts.Running + counts.Succeeded + counts.Failed + counts.Cancelled + counts.Expired + counts.TargetAuthorityRevoked
	if total != uint64(len(value.Targets)) {
		return false
	}
	return value.TargetGroup == nil || canonicalid.Valid(value.TargetGroup.GroupID) && value.TargetGroup.Revision > 0 && value.TargetGroup.Name != "" && utf8.ValidString(value.TargetGroup.Name) && canonicalOwnerOperationDigest(value.TargetGroup.MembershipDigest)
}

func validOwnerCampaignState(value string) bool {
	switch value {
	case "active", "awaiting-promotion", "halted", "stopping", "completed", "cancelled":
		return true
	}
	return false
}

func (routes ownerCampaignRoutes) writeBoundedJSON(writer http.ResponseWriter, status int, value any) {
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

func writeOwnerCampaignFailure(writer http.ResponseWriter, err error) {
	switch {
	case writePolicyKeyLost(writer, err):
	case errors.Is(err, ErrOwnerCampaignInvalid):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, ErrOwnerCampaignForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, ErrOwnerCampaignNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, ErrOwnerCampaignConflict):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
