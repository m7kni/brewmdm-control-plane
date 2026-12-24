package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// PreauthorizedEnrollmentRouteService is the HTTP adapter's narrow service
// boundary. The service rechecks fresh Owner authority inside each database
// transaction; this interface carries only the authenticated session.
type PreauthorizedEnrollmentRouteService interface {
	Mint(context.Context, auth.Session, endpoint.PreauthorizedEnrollmentMintRequest) (endpoint.PreauthorizedEnrollmentMintResult, error)
	List(context.Context, auth.Session, endpoint.PreauthorizedEnrollmentListRequest) (endpoint.PreauthorizedEnrollmentListResult, error)
	Revoke(context.Context, auth.Session, string) (endpoint.PreauthorizedEnrollmentRevokeResult, error)
}

// PreauthorizedEnrollmentRoutesConfig freezes the optional Owner browser
// surface. A nil RouterConfig field leaves all three paths absent.
type PreauthorizedEnrollmentRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        PreauthorizedEnrollmentRouteService
	ExpectedOrigin string
}

func MountPreauthorizedEnrollmentRoutes(router chi.Router, config PreauthorizedEnrollmentRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("preauthorized enrollment routes require browser sessions, service, and canonical HTTPS origin")
	}
	routes := preauthorizedEnrollmentRoutes{sessions: config.Sessions, service: config.Service, expectedOrigin: config.ExpectedOrigin}
	router.Method(http.MethodPost, "/api/v1/device-enrollment/preauthorizations", grantedAgentOperation{agentOperation{authz.ApproveDeviceEnrollment, routes.mint}, apitoken.AgentEnrolmentPreauthorizations})
	router.Method(http.MethodGet, "/api/v1/device-enrollment/preauthorizations", agentOperation{authz.ApproveDeviceEnrollment, routes.list})
	router.Method(http.MethodPost, "/api/v1/device-enrollment/preauthorizations/{authorizationId}/revoke", agentOperation{authz.ApproveDeviceEnrollment, routes.revoke})
	return nil
}

type preauthorizedEnrollmentRoutes struct {
	sessions       OwnerEnrollmentSessions
	service        PreauthorizedEnrollmentRouteService
	expectedOrigin string
}

func (routes preauthorizedEnrollmentRoutes) mint(writer http.ResponseWriter, request *http.Request) {
	if !routes.validOwnerOrAgentMutationRequest(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	body, ok := preauthorizedEnrollmentBody(request)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, err := decodePreauthorizedObject(body, preauthorizedEnrollmentMintFields, false)
	if err != nil || !preauthorizedMintRequiredFieldsPresent(fields) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	requestValue, parameter, ok := parsePreauthorizedEnrollmentMintRequest(fields)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: parameter})
		return
	}
	session, ok := (ownerEnrollmentRoutes{sessions: routes.sessions, expectedOrigin: routes.expectedOrigin}).authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.service.Mint(request.Context(), session, requestValue)
	if err != nil {
		if errors.Is(err, endpoint.ErrPreauthorizedEnrollmentInvalid) {
			writeFailure(writer, FailureSet{Schema: err, Parameter: "expiresAt"})
			return
		}
		writePreauthorizedEnrollmentFailure(writer, err)
		return
	}
	if !validPreauthorizedMintResult(result, requestValue) {
		writeFailure(writer, FailureSet{Dependency: endpoint.ErrPreauthorizedEnrollmentUnavailable})
		return
	}
	authorizations := make([]map[string]any, 0, len(result.Authorizations))
	for _, authorization := range result.Authorizations {
		authorizations = append(authorizations, preauthorizedMintResponse(authorization))
	}
	writeNoStoreJSON(writer, http.StatusCreated, map[string]any{
		"schemaVersion": 1, "authorizations": authorizations,
	})
}

func (routes preauthorizedEnrollmentRoutes) list(writer http.ResponseWriter, request *http.Request) {
	if !routes.validListRequest(request) || !preauthorizedEnrollmentEmptyBody(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	query, parameter, ok := parsePreauthorizedEnrollmentListQuery(request.URL.RawQuery)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: parameter})
		return
	}
	session, ok := (ownerEnrollmentRoutes{sessions: routes.sessions, expectedOrigin: routes.expectedOrigin}).authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.service.List(request.Context(), session, query)
	if err != nil {
		writePreauthorizedEnrollmentFailure(writer, err)
		return
	}
	if !validPreauthorizedListResult(result) {
		writeFailure(writer, FailureSet{Dependency: endpoint.ErrPreauthorizedEnrollmentUnavailable})
		return
	}
	items := make([]map[string]any, 0, len(result.Items))
	for _, authorization := range result.Items {
		items = append(items, preauthorizedListResponse(authorization))
	}
	var next any
	if result.NextAuthorizationID != "" {
		next = result.NextAuthorizationID
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{
		"schemaVersion": 1, "items": items, "nextAuthorizationId": next, "total": result.Total,
	})
}

func (routes preauthorizedEnrollmentRoutes) revoke(writer http.ResponseWriter, request *http.Request) {
	if !routes.validOwnerOrAgentMutationRequest(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	body, ok := preauthorizedEnrollmentBody(request)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, err := decodePreauthorizedObject(body, map[string]preauthorizedBodyField{}, true); err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	authorizationID := chi.URLParam(request, "authorizationId")
	if !canonicalPreauthorizedRouteUUID(authorizationID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := (ownerEnrollmentRoutes{sessions: routes.sessions, expectedOrigin: routes.expectedOrigin}).authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.service.Revoke(request.Context(), session, authorizationID)
	if err != nil {
		writePreauthorizedEnrollmentFailure(writer, err)
		return
	}
	if !validPreauthorizedRevokeResult(result, authorizationID) {
		writeFailure(writer, FailureSet{Dependency: endpoint.ErrPreauthorizedEnrollmentUnavailable})
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{
		"schemaVersion": 1,
		"authorization": map[string]any{
			"id": result.ID, "state": result.State, "generation": result.Generation,
			"revokedAt": result.RevokedAt.UTC(), "useCount": result.UseCount,
			"alreadyRevoked": result.AlreadyRevoked,
		},
	})
}

// validOwnerOrAgentMutationRequest checks framing for a mutation route an
// admitted agent grant may also call: the agent sends no Origin or fetch metadata.
func (routes preauthorizedEnrollmentRoutes) validOwnerOrAgentMutationRequest(request *http.Request) bool {
	return request.URL.RawQuery == "" && !request.URL.ForceQuery && exactSingletonHeader(request, "Content-Type", "application/json") &&
		ownerTransportHeader(request, "Origin", routes.expectedOrigin) &&
		ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") &&
		ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") &&
		len(request.Header.Values("Content-Encoding")) == 0 &&
		len(request.Header.Values("Idempotency-Key")) == 0
}

func (routes preauthorizedEnrollmentRoutes) validListRequest(request *http.Request) bool {
	origins := request.Header.Values("Origin")
	return len(request.Header.Values("Content-Type")) == 0 &&
		(len(origins) == 0 || exactSingletonHeader(request, "Origin", routes.expectedOrigin)) &&
		ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") &&
		ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") &&
		len(request.Header.Values("Content-Encoding")) == 0 && len(request.Header.Values("Idempotency-Key")) == 0
}

func preauthorizedEnrollmentBody(request *http.Request) ([]byte, bool) {
	if request.Body == nil {
		return nil, false
	}
	limit := int64(browserauth.BrowserAuthOuterIngressBytes)
	body, err := io.ReadAll(io.LimitReader(request.Body, limit+1))
	return body, err == nil && int64(len(body)) <= limit && len(body) > 0
}

func preauthorizedEnrollmentEmptyBody(request *http.Request) bool {
	if request.Body == nil {
		return true
	}
	limit := int64(browserauth.BrowserAuthOuterIngressBytes)
	body, err := io.ReadAll(io.LimitReader(request.Body, limit+1))
	return err == nil && len(body) == 0 && int64(len(body)) <= limit
}

type preauthorizedBodyKind uint8

const (
	preauthorizedBodyString preauthorizedBodyKind = iota + 1
	preauthorizedBodyNumber
	preauthorizedBodyNullableString
)

type preauthorizedBodyField struct{ kind preauthorizedBodyKind }

var preauthorizedEnrollmentMintFields = map[string]preauthorizedBodyField{
	"count":                 {kind: preauthorizedBodyNumber},
	"endpointUpdateVariant": {kind: preauthorizedBodyString},
	"placement":             {kind: preauthorizedBodyNullableString},
	"targetGroupId":         {kind: preauthorizedBodyString},
	"expiresAt":             {kind: preauthorizedBodyString},
	// maximumUses is optional; absent means a one-use authorisation.
	"maximumUses": {kind: preauthorizedBodyNumber},
	// platform is optional; absent means macOS.
	"platform": {kind: preauthorizedBodyString},
}

func preauthorizedMintRequiredFieldsPresent(fields map[string]json.RawMessage) bool {
	for key := range preauthorizedEnrollmentMintFields {
		if _, present := fields[key]; !present && key != "maximumUses" && key != "platform" {
			return false
		}
	}
	return true
}

func decodePreauthorizedObject(input []byte, fields map[string]preauthorizedBodyField, requiredFields bool) (map[string]json.RawMessage, error) {
	if err := validateRawJSONEncoding(input); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.UseNumber()
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	delimiter, ok := token.(json.Delim)
	if !ok || delimiter != '{' {
		return nil, errors.New("preauthorized request must be an object")
	}
	result := make(map[string]json.RawMessage, len(fields))
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		key, ok := token.(string)
		if !ok {
			return nil, errors.New("preauthorized request key is invalid")
		}
		field, known := fields[key]
		if !known {
			return nil, fmt.Errorf("unknown preauthorized request key %q", key)
		}
		if _, duplicate := result[key]; duplicate {
			return nil, fmt.Errorf("duplicate preauthorized request key %q", key)
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, err
		}
		switch field.kind {
		case preauthorizedBodyString:
			if _, ok := decodeJSONString(raw); !ok {
				return nil, errors.New("preauthorized request value must be a string")
			}
		case preauthorizedBodyNumber:
			if _, err := strconv.ParseUint(string(raw), 10, 64); err != nil {
				return nil, errors.New("preauthorized request value must be a decimal number")
			}
		case preauthorizedBodyNullableString:
			if !bytes.Equal(raw, []byte("null")) {
				if _, ok := decodeJSONString(raw); !ok {
					return nil, errors.New("preauthorized nullable value is invalid")
				}
			}
		default:
			return nil, errors.New("preauthorized request schema is invalid")
		}
		result[key] = raw
	}
	if token, err := decoder.Token(); err != nil {
		return nil, err
	} else if delimiter, ok := token.(json.Delim); !ok || delimiter != '}' {
		return nil, errors.New("preauthorized request object is not closed")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing preauthorized request data")
	}
	if requiredFields && len(result) != len(fields) {
		return nil, errors.New("preauthorized request is incomplete")
	}
	return result, nil
}

func parsePreauthorizedEnrollmentMintRequest(fields map[string]json.RawMessage) (endpoint.PreauthorizedEnrollmentMintRequest, string, bool) {
	count, err := strconv.ParseUint(string(fields["count"]), 10, 64)
	if err != nil || count < 1 || count > endpoint.PreauthorizedEnrollmentMaximumCount {
		return endpoint.PreauthorizedEnrollmentMintRequest{}, "count", false
	}
	variant, ok := decodeJSONString(fields["endpointUpdateVariant"])
	if !ok || (variant != "test" && variant != "production") {
		return endpoint.PreauthorizedEnrollmentMintRequest{}, "endpointUpdateVariant", false
	}
	var placement *string
	if !bytes.Equal(fields["placement"], []byte("null")) {
		value, ok := decodeJSONString(fields["placement"])
		if !ok || !validPreauthorizedPlacement(value) {
			return endpoint.PreauthorizedEnrollmentMintRequest{}, "placement", false
		}
		placement = &value
	}
	targetGroupID, ok := decodeJSONString(fields["targetGroupId"])
	if !ok || !canonicalPreauthorizedRouteUUID(targetGroupID) {
		return endpoint.PreauthorizedEnrollmentMintRequest{}, "targetGroupId", false
	}
	expiresAtValue, ok := decodeJSONString(fields["expiresAt"])
	if !ok {
		return endpoint.PreauthorizedEnrollmentMintRequest{}, "expiresAt", false
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, expiresAtValue)
	if err != nil || expiresAt.Location() != time.UTC || expiresAt.Format(time.RFC3339Nano) != expiresAtValue {
		return endpoint.PreauthorizedEnrollmentMintRequest{}, "expiresAt", false
	}
	maximumUses := uint64(1)
	if raw, present := fields["maximumUses"]; present {
		maximumUses, err = strconv.ParseUint(string(raw), 10, 64)
		if err != nil || maximumUses < 1 || maximumUses > uint64(endpoint.PreauthorizedEnrollmentMaximumReusableUses) {
			return endpoint.PreauthorizedEnrollmentMintRequest{}, "maximumUses", false
		}
	}
	platform := endpoint.PreauthorizedEnrollmentPlatform
	if raw, present := fields["platform"]; present {
		platform, ok = decodeJSONString(raw)
		if !ok || endpoint.EnrollmentCustodyFor(platform) == "" {
			return endpoint.PreauthorizedEnrollmentMintRequest{}, "platform", false
		}
	}
	return endpoint.PreauthorizedEnrollmentMintRequest{
		Platform: platform, Count: int(count), EndpointUpdateVariant: variant, Placement: placement,
		TargetGroupID: targetGroupID, ExpiresAt: expiresAt, MaximumUses: int(maximumUses), // #nosec G115 -- bounded above by PreauthorizedEnrollmentMaximumReusableUses.
	}, "", true
}

func validPreauthorizedPlacement(value string) bool {
	if len(value) < 1 || len(value) > 256 {
		return false
	}
	for _, character := range value {
		if character <= 0x1f || character >= 0x7f && character <= 0x9f {
			return false
		}
	}
	return true
}

func parsePreauthorizedEnrollmentListQuery(rawQuery string) (endpoint.PreauthorizedEnrollmentListRequest, string, bool) {
	if rawQuery == "" {
		return endpoint.PreauthorizedEnrollmentListRequest{Limit: endpoint.PreauthorizedEnrollmentDefaultLimit}, "", true
	}
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return endpoint.PreauthorizedEnrollmentListRequest{}, "", false
	}
	for key, items := range values {
		if key != "limit" && key != "afterAuthorizationId" && key != "state" && key != "targetGroupId" {
			return endpoint.PreauthorizedEnrollmentListRequest{}, "", false
		}
		if len(items) != 1 || items[0] == "" {
			return endpoint.PreauthorizedEnrollmentListRequest{}, key, false
		}
	}
	limit := endpoint.PreauthorizedEnrollmentDefaultLimit
	if value, ok := values["limit"]; ok {
		parsed, err := strconv.ParseUint(value[0], 10, 64)
		if err != nil || parsed < 1 || parsed > endpoint.PreauthorizedEnrollmentMaximumCount || strconv.FormatUint(parsed, 10) != value[0] {
			return endpoint.PreauthorizedEnrollmentListRequest{}, "limit", false
		}
		limit = int(parsed)
	}
	after := ""
	if value, ok := values["afterAuthorizationId"]; ok {
		if !canonicalPreauthorizedRouteUUID(value[0]) {
			return endpoint.PreauthorizedEnrollmentListRequest{}, "afterAuthorizationId", false
		}
		after = value[0]
	}
	state := ""
	if value, ok := values["state"]; ok {
		if !validPreauthorizedEnrollmentState(value[0]) {
			return endpoint.PreauthorizedEnrollmentListRequest{}, "state", false
		}
		state = value[0]
	}
	targetGroupID := ""
	if value, ok := values["targetGroupId"]; ok {
		if !canonicalPreauthorizedRouteUUID(value[0]) {
			return endpoint.PreauthorizedEnrollmentListRequest{}, "targetGroupId", false
		}
		targetGroupID = value[0]
	}
	return endpoint.PreauthorizedEnrollmentListRequest{Limit: limit, AfterAuthorizationID: after, State: state, TargetGroupID: targetGroupID}, "", true
}

func validPreauthorizedEnrollmentState(value string) bool {
	switch value {
	case "active", "reserved", "consumed", "revoked", "expired":
		return true
	default:
		return false
	}
}

func writePreauthorizedEnrollmentFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, endpoint.ErrPreauthorizedEnrollmentInvalid):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, endpoint.ErrPreauthorizedEnrollmentNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, endpoint.ErrPreauthorizedEnrollmentConflict):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

func validPreauthorizedMintResult(result endpoint.PreauthorizedEnrollmentMintResult, request endpoint.PreauthorizedEnrollmentMintRequest) bool {
	wantCount, wantUses := request.Count, request.MaximumUses
	if wantCount < 1 || wantCount > endpoint.PreauthorizedEnrollmentMaximumCount || len(result.Authorizations) != wantCount {
		return false
	}
	if wantUses == 0 {
		wantUses = 1
	}
	for _, value := range result.Authorizations {
		if !canonicalUUID(value.ID) || !canonicalPreauthorizedRouteUUID(value.InstanceID) || !canonicalUUID(value.MintBatchID) || value.Platform != request.Platform || !validPreauthorizedCustody(value) || (value.EndpointUpdateVariant != "test" && value.EndpointUpdateVariant != "production") || !canonicalUUID(value.TargetGroupID) || value.State != "active" || int(value.MaximumUses) != wantUses || value.UseCount != 0 || len(value.Capability) != 43 {
			return false
		}
		decoded, err := base64.RawURLEncoding.DecodeString(value.Capability)
		if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != value.Capability || !value.ExpiresAt.After(value.CreatedAt) || value.CreatedAt.Location() != time.UTC || value.ExpiresAt.Location() != time.UTC || value.ExpiresAt.Sub(value.CreatedAt) > endpoint.PreauthorizedEnrollmentLifetimeLimit(wantUses) {
			return false
		}
		if value.Placement != nil && !validPreauthorizedPlacement(*value.Placement) {
			return false
		}
	}
	return true
}

// validPreauthorizedCustody accepts each platform with its own custody only.
func validPreauthorizedCustody(value endpoint.PreauthorizedEnrollmentAuthorization) bool {
	custody := endpoint.EnrollmentCustodyFor(value.Platform)
	return custody != "" && value.DeviceIdentityCustody == custody
}

func validPreauthorizedListResult(result endpoint.PreauthorizedEnrollmentListResult) bool {
	if result.Total < int64(len(result.Items)) || len(result.Items) > endpoint.PreauthorizedEnrollmentMaximumCount || result.NextAuthorizationID != "" && !canonicalPreauthorizedRouteUUID(result.NextAuthorizationID) {
		return false
	}
	for _, value := range result.Items {
		if !canonicalUUID(value.ID) || !canonicalUUID(value.MintBatchID) || value.BatchSize < 1 || value.TargetGroupName == "" || !validPreauthorizedCustody(value) || (value.EndpointUpdateVariant != "test" && value.EndpointUpdateVariant != "production") || !canonicalUUID(value.TargetGroupID) || !validPreauthorizedEnrollmentState(value.State) || value.Generation < 1 || value.MaximumUses < 1 || int(value.MaximumUses) > endpoint.PreauthorizedEnrollmentMaximumReusableUses || value.UseCount < 0 || value.UseCount > value.MaximumUses || !value.ExpiresAt.After(value.CreatedAt) {
			return false
		}
		if value.CreatedAt.Location() != time.UTC || value.ExpiresAt.Location() != time.UTC || value.ExpiresAt.Sub(value.CreatedAt) > endpoint.PreauthorizedEnrollmentLifetimeLimit(int(value.MaximumUses)) || len(value.BoundDeviceKeyFingerprint) != 0 && len(value.BoundDeviceKeyFingerprint) != 32 {
			return false
		}
		for _, timestamp := range []*time.Time{value.BoundAt, value.ReservedAt, value.ConsumedAt, value.RevokedAt, value.ExpiredAt} {
			if timestamp != nil && timestamp.Location() != time.UTC {
				return false
			}
		}
		if value.Placement != nil && !validPreauthorizedPlacement(*value.Placement) {
			return false
		}
	}
	return true
}

func validPreauthorizedRevokeResult(result endpoint.PreauthorizedEnrollmentRevokeResult, requestedID string) bool {
	// A reusable token may be revoked after some of its uses were spent.
	return result.ID == requestedID && result.State == "revoked" && result.Generation > 0 && result.UseCount >= 0 && !result.RevokedAt.IsZero() && result.RevokedAt.Location() == time.UTC
}

func canonicalPreauthorizedRouteUUID(value string) bool {
	return canonicalUUID(value)
}

func preauthorizedMintResponse(value endpoint.PreauthorizedEnrollmentAuthorization) map[string]any {
	return map[string]any{
		"id": value.ID, "instanceId": value.InstanceID, "capability": value.Capability, "platform": value.Platform,
		"deviceIdentityCustody": value.DeviceIdentityCustody, "endpointUpdateVariant": value.EndpointUpdateVariant,
		"placement": value.Placement, "targetGroupId": value.TargetGroupID, "expiresAt": value.ExpiresAt.UTC(),
		"state": value.State, "maximumUses": value.MaximumUses, "useCount": value.UseCount, "createdAt": value.CreatedAt.UTC(),
	}
}

func preauthorizedListResponse(value endpoint.PreauthorizedEnrollmentAuthorization) map[string]any {
	var fingerprint any
	if len(value.BoundDeviceKeyFingerprint) != 0 {
		fingerprint = base64.RawURLEncoding.EncodeToString(value.BoundDeviceKeyFingerprint)
	}
	return map[string]any{
		"id": value.ID, "platform": value.Platform, "deviceIdentityCustody": value.DeviceIdentityCustody,
		"endpointUpdateVariant": value.EndpointUpdateVariant, "placement": value.Placement,
		"mintBatchId": value.MintBatchID, "batchSize": value.BatchSize, "targetGroupId": value.TargetGroupID,
		"targetGroupName": value.TargetGroupName, "expiresAt": value.ExpiresAt.UTC(), "state": value.State,
		"generation": value.Generation, "maximumUses": value.MaximumUses, "useCount": value.UseCount,
		"boundDeviceKeyFingerprint": fingerprint, "reservedAt": value.ReservedAt,
		"consumedAt": value.ConsumedAt, "revokedAt": value.RevokedAt, "expiredAt": value.ExpiredAt,
		"createdAt": value.CreatedAt.UTC(),
	}
}
