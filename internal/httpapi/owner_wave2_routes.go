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
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type OwnerWaveTwoReads interface {
	ListDevices(context.Context, auth.Session, string) (ownerread.DevicePage, error)
	ListDevicesQuery(context.Context, auth.Session, ownerread.ListQuery) (ownerread.DevicePage, error)
	Device(context.Context, auth.Session, string) (ownerread.Device, error)
	InventoryQuery(context.Context, auth.Session, string, ownerread.DepthQuery) (ownerread.InventoryPage, error)
	Policy(context.Context, auth.Session) (ownerread.PolicyResponse, error)
}

const ownerUpgradeDeferralsPath = "/api/v1/policy/upgrade-deferrals"

type ownerUpgradeDeferralReader interface {
	UpgradeDeferrals(context.Context, auth.Session) (ownerread.UpgradeDeferralPage, error)
}

type OwnerPolicyActivation interface {
	Activate(context.Context, policy.ActivationRequest) (policy.ActivationReceipt, error)
}

type OwnerComplianceRead interface {
	Read(context.Context, auth.Session, string) (compliance.DeviceCompliance, error)
}

type OwnerWaveTwoRoutesConfig struct {
	Sessions        OwnerEnrollmentSessions
	Reads           OwnerWaveTwoReads
	Activation      OwnerPolicyActivation
	Compliance      OwnerComplianceRead
	BreachGroups    *groups.Service
	ExpectedOrigin  string
	CursorUTF8Bytes uint64
	ResponseBytes   uint64
}

func MountOwnerWaveTwoRoutes(router chi.Router, config OwnerWaveTwoRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Reads == nil || config.Activation == nil || config.Compliance == nil || !validHTTPSOrigin(config.ExpectedOrigin) ||
		config.CursorUTF8Bytes == 0 || config.ResponseBytes == 0 || config.CursorUTF8Bytes >= uint64(math.MaxInt64) || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete Owner Wave 2 route dependencies are required")
	}
	routes := ownerWaveTwoRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	routes.mountHomebrewBreach(router)
	router.Method(http.MethodGet, "/api/v1/devices", readScoped(apitoken.FleetRead, routes.devices, routes.devicesScoped))
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}", readScoped(apitoken.FleetRead, routes.device, routes.deviceScoped))
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/inventory/homebrew", agentOperation{authz.FleetRead, routes.inventory})
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/compliance/homebrew", agentOperation{authz.FleetRead, routes.compliance})
	router.Method(http.MethodGet, "/api/v1/policy", agentOperation{authz.PolicyRead, routes.currentPolicy})
	router.Method(http.MethodPost, "/api/v1/policy/activate", agentOperation{authz.PolicyActivate, routes.activatePolicy})
	if reader, ok := config.Reads.(ownerUpgradeDeferralReader); ok {
		router.Method(http.MethodGet, ownerUpgradeDeferralsPath, agentOperation{authz.PolicyActivate, routes.upgradeDeferrals(reader)})
	}
	return nil
}

type ownerWaveTwoRoutes struct {
	config  OwnerWaveTwoRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes ownerWaveTwoRoutes) devices(writer http.ResponseWriter, request *http.Request) {
	parameters := request.URL.Query()
	csv := wantsMatchingCSV(request)
	query, parameter, ok := routes.deviceListQuery(parameters, csv)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: parameter})
		return
	}
	session, ok := routes.authorizeListGET(writer, request)
	if !ok {
		return
	}
	if csv {
		showHidden := parameters.Has("showHidden")
		writeMatchingCSV(writer, request, "devices", query.Cursor, routes.config.ResponseBytes, deviceCSVColumns, func(cursor string) (matchingPage[ownerread.Device], error) {
			query.Cursor = cursor
			page, err := routes.config.Reads.ListDevicesQuery(request.Context(), session, query)
			// The database default is not a native package update channel.
			for i := range page.Items {
				if page.Items[i].Platform == "linux" {
					page.Items[i].UpdateRing = nil
				}
			}
			result := matchingPage[ownerread.Device]{items: page.Items, next: page.NextCursor}
			if !showHidden {
				result.exclude = func(device ownerread.Device) bool {
					mdm := device.MDMEnrolment
					return mdm != nil && mdm.Inactivity != nil && mdm.Inactivity.HiddenByDefault
				}
			}
			return result, err
		}, routes.writeReadFailure)
		return
	}
	result, err := routes.config.Reads.ListDevicesQuery(request.Context(), session, query)
	if err != nil {
		routes.writeReadFailure(writer, err)
		return
	}
	routes.writeBoundedJSON(writer, result)
}

func (routes ownerWaveTwoRoutes) deviceListQuery(query url.Values, csv bool) (ownerread.ListQuery, string, bool) {
	result := ownerread.ListQuery{Filters: map[string]string{}}
	allowed := map[string]bool{"view": true, "search": true, "sort": true, "direction": true, "cursor": true, "status": true, "placement": true, "ring": true, "liveness": true, "agentReleaseMismatch": true, "policyDeviation": true, "retired": true, "license": true, "licenseUnknown": true, "vulnerabilityKind": true, "vulnerabilityIdentity": true, "vulnerabilityAdvisoryId": true, "osVersion": true, "supervised": true, "enrolmentType": true, "user": true, "group": true, "tag": true, "platform": true, "warrantyEndsWithinDays": true, "leaseEndsWithinDays": true}
	for key, values := range query {
		if key == "showHidden" {
			// This is an export projection of authorised rows, not a source filter.
			if !csv || len(values) != 1 || values[0] != "1" {
				return ownerread.ListQuery{}, key, false
			}
			continue
		}
		if !allowed[key] || len(values) != 1 || values[0] == "" || !utf8.ValidString(values[0]) || strings.ContainsRune(values[0], '\x00') || uint64(len([]byte(values[0]))) > routes.config.CursorUTF8Bytes {
			return ownerread.ListQuery{}, key, false
		}
		value := values[0]
		switch key {
		case "search":
			result.Search = value
		case "sort":
			result.Sort = value
		case "direction":
			result.Direction = value
		case "cursor":
			result.Cursor = value
		default:
			result.Filters[key] = value
		}
	}
	if query.Has("view") && (csv || !result.ComplianceRoster()) {
		return ownerread.ListQuery{}, "view", false
	}
	if result.Sort == "" && result.Direction != "" {
		return ownerread.ListQuery{}, "sort", false
	}
	if result.Sort != "" && (result.Direction == "" || (result.Direction != "asc" && result.Direction != "desc")) {
		return ownerread.ListQuery{}, "direction", false
	}
	if result.Sort != "" {
		switch result.Sort {
		case "name", "placement", "createdAt", "lastSeenAt", "platform", "osVersion", "compliance":
		default:
			return ownerread.ListQuery{}, "sort", false
		}
	}
	if state := result.Filters["status"]; state != "" && state != "active" && state != "revoked" {
		return ownerread.ListQuery{}, "status", false
	}
	if platform := result.Filters["platform"]; platform != "" && platform != "macos" && platform != "linux" {
		return ownerread.ListQuery{}, "platform", false
	}
	if ring := result.Filters["ring"]; ring != "" && ring != "canary" && ring != "early" && ring != "broad" {
		return ownerread.ListQuery{}, "ring", false
	}
	if liveness := result.Filters["liveness"]; liveness != "" && liveness != "current" && liveness != "stale" && liveness != "never-seen" {
		return ownerread.ListQuery{}, "liveness", false
	}
	for _, key := range []string{"agentReleaseMismatch", "policyDeviation", "licenseUnknown"} {
		if value := result.Filters[key]; value != "" && value != "true" {
			return ownerread.ListQuery{}, key, false
		}
	}
	for _, key := range []string{"supervised", "retired"} {
		if value := result.Filters[key]; value != "" && value != "true" && value != "false" {
			return ownerread.ListQuery{}, key, false
		}
	}
	if value := result.Filters["enrolmentType"]; value != "" && value != "device" && value != "user-enrollment-device" {
		return ownerread.ListQuery{}, "enrolmentType", false
	}
	if value := result.Filters["group"]; value != "" && !canonicalid.Valid(value) {
		return ownerread.ListQuery{}, "group", false
	}
	for _, key := range []string{"warrantyEndsWithinDays", "leaseEndsWithinDays"} {
		if value := result.Filters[key]; value != "" {
			if days, err := strconv.ParseUint(value, 10, 31); err != nil || strconv.FormatUint(days, 10) != value {
				return ownerread.ListQuery{}, key, false
			}
		}
	}
	if result.Filters["license"] != "" && result.Filters["licenseUnknown"] != "" {
		return ownerread.ListQuery{}, "license", false
	}
	vulnerabilityKind, vulnerabilityIdentity, vulnerabilityAdvisoryID := result.Filters["vulnerabilityKind"], result.Filters["vulnerabilityIdentity"], result.Filters["vulnerabilityAdvisoryId"]
	if (vulnerabilityKind == "") != (vulnerabilityIdentity == "") || (vulnerabilityAdvisoryID != "" && vulnerabilityKind == "") || (vulnerabilityKind != "" && vulnerabilityKind != "formula") {
		if vulnerabilityKind == "" {
			return ownerread.ListQuery{}, "vulnerabilityKind", false
		}
		if vulnerabilityKind != "formula" {
			return ownerread.ListQuery{}, "vulnerabilityKind", false
		}
		return ownerread.ListQuery{}, "vulnerabilityIdentity", false
	}
	return result, "", true
}

func (routes ownerWaveTwoRoutes) device(writer http.ResponseWriter, request *http.Request) {
	session, cursor, ok := routes.authorizeGET(writer, request)
	if !ok {
		return
	}
	if cursor != "" {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	deviceID := chi.URLParam(request, "deviceId")
	if !canonicalid.Valid(deviceID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := routes.config.Reads.Device(request.Context(), session, deviceID)
	if err != nil {
		routes.writeReadFailure(writer, err)
		return
	}
	routes.writeBoundedJSON(writer, result)
}

func (routes ownerWaveTwoRoutes) inventory(writer http.ResponseWriter, request *http.Request) {
	query, ok := routes.inventoryQuery(request)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorizeListGET(writer, request)
	if !ok {
		return
	}
	deviceID := chi.URLParam(request, "deviceId")
	if !canonicalid.Valid(deviceID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := routes.config.Reads.InventoryQuery(request.Context(), session, deviceID, query)
	if err != nil {
		routes.writeReadFailure(writer, err)
		return
	}
	routes.writeBoundedJSON(writer, result)
}

func (routes ownerWaveTwoRoutes) inventoryQuery(request *http.Request) (ownerread.DepthQuery, bool) {
	values := request.URL.Query()
	query := ownerread.DepthQuery{Filters: map[string]string{}}
	for key, entries := range values {
		if len(entries) != 1 || entries[0] == "" || !utf8.ValidString(entries[0]) || uint64(len([]byte(entries[0]))) > routes.config.CursorUTF8Bytes {
			return ownerread.DepthQuery{}, false
		}
		switch key {
		case "search":
			query.Search = entries[0]
		case "sort":
			query.Sort = entries[0]
		case "direction":
			query.Direction = entries[0]
		case "cursor":
			query.Cursor = entries[0]
		case "kind", "outdated":
			query.Filters[key] = entries[0]
		default:
			return ownerread.DepthQuery{}, false
		}
	}
	if (query.Sort == "") != (query.Direction == "") {
		return ownerread.DepthQuery{}, false
	}
	if err := ownerread.ValidateDepthQuery("inventory", query); err != nil {
		return ownerread.DepthQuery{}, false
	}
	return query, true
}

func (routes ownerWaveTwoRoutes) compliance(writer http.ResponseWriter, request *http.Request) {
	session, cursor, ok := routes.authorizeGET(writer, request)
	if !ok {
		return
	}
	if cursor != "" {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	deviceID := chi.URLParam(request, "deviceId")
	if !canonicalid.Valid(deviceID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := routes.config.Compliance.Read(request.Context(), session, deviceID)
	if err != nil {
		switch {
		case errors.Is(err, compliance.ErrInvalidInput):
			writeFailure(writer, FailureSet{Schema: err})
		case errors.Is(err, compliance.ErrForbidden):
			writeFailure(writer, FailureSet{Authorization: err})
		case errors.Is(err, compliance.ErrNotFound):
			writeFailure(writer, FailureSet{Resource: err})
		default:
			writeFailure(writer, FailureSet{Dependency: err})
		}
		return
	}
	routes.writeBoundedJSON(writer, result)
}

func (routes ownerWaveTwoRoutes) currentPolicy(writer http.ResponseWriter, request *http.Request) {
	session, cursor, ok := routes.authorizeGET(writer, request)
	if !ok {
		return
	}
	if cursor != "" {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := routes.config.Reads.Policy(request.Context(), session)
	if err != nil {
		routes.writeReadFailure(writer, err)
		return
	}
	routes.writeBoundedJSON(writer, result)
}

func (routes ownerWaveTwoRoutes) upgradeDeferrals(reader ownerUpgradeDeferralReader) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.RawQuery != "" || !emptyBody(request) || headerPresent(request, "Authorization") {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		session, ok := routes.authorizeListGET(writer, request)
		if !ok {
			return
		}
		page, err := reader.UpgradeDeferrals(request.Context(), session)
		if err != nil {
			routes.writeReadFailure(writer, err)
			return
		}
		routes.writeBoundedJSON(writer, page)
	}
}

func (routes ownerWaveTwoRoutes) activatePolicy(writer http.ResponseWriter, request *http.Request) {
	if !routes.browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	idempotencyKey, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !ok || !validAgentIdempotencyKey(idempotencyKey) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if browserauth.BrowserAuthOuterIngressBytes >= uint64(math.MaxInt64) || request.Body == nil {
		writeFailure(writer, FailureSet{Dependency: policy.ErrPolicyUnavailable})
		return
	}
	maximum := int64(browserauth.BrowserAuthOuterIngressBytes)
	raw, err := io.ReadAll(io.LimitReader(request.Body, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	expectedRevision, input, err := decodePolicyActivation(raw)
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	idempotencyDigest := sha256.Sum256([]byte("brewmdm.policy-activation.idempotency/v1\x00" + idempotencyKey))
	requestFingerprint := sha256.Sum256(append([]byte("brewmdm.policy-activation.request/v1\x00"), raw...))
	activationRequest, err := newPolicyActivationRequest(session, expectedRevision, endpoint.IdempotencyDigest(idempotencyDigest[:]), endpoint.RequestFingerprint(requestFingerprint[:]), input)
	if err != nil {
		writeFailure(writer, FailureSet{Schema: err})
		return
	}
	receipt, err := routes.config.Activation.Activate(request.Context(), activationRequest)
	if err != nil {
		writeActivationFailure(writer, err)
		return
	}
	if (receipt.Status != policy.ActivationStatusActivated && receipt.Status != policy.ActivationStatusReplayed) || !canonicalid.Valid(receipt.PolicyID) || receipt.Revision == 0 || receipt.ActivatedAt.IsZero() || !canonicalid.Valid(receipt.ActivatedByOwnerUserID) {
		writeFailure(writer, FailureSet{Dependency: policy.ErrPolicyUnavailable})
		return
	}
	routes.writeBoundedJSON(writer, map[string]any{"status": receipt.Status, "receipt": map[string]any{
		"policyId": receipt.PolicyID, "revision": receipt.Revision, "activatedAt": receipt.ActivatedAt.UTC(), "activatedByOwnerUserId": receipt.ActivatedByOwnerUserID,
	}})
}

// newPolicyActivationRequest builds the browser session request, or the
// agent-grant request for an admitted agent, which has no session.
func newPolicyActivationRequest(session auth.Session, expectedRevision uint64, idempotency endpoint.IdempotencyDigest, fingerprint endpoint.RequestFingerprint, input policy.AuthoringInput) (policy.ActivationRequest, error) {
	if session.AgentGrant != nil {
		return policy.NewAgentActivationRequest(session, expectedRevision, idempotency, fingerprint, input)
	}
	return policy.NewActivationRequest(session.UserID, session.ID, expectedRevision, idempotency, fingerprint, input)
}

func (routes ownerWaveTwoRoutes) authorizeGET(writer http.ResponseWriter, request *http.Request) (auth.Session, string, bool) {
	if !routes.validGETHeaders(writer, request) {
		return auth.Session{}, "", false
	}
	cursor, ok := routes.cursor(request)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, "", false
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	return session, cursor, ok
}

func (routes ownerWaveTwoRoutes) authorizeListGET(writer http.ResponseWriter, request *http.Request) (auth.Session, bool) {
	if !routes.validGETHeaders(writer, request) {
		return auth.Session{}, false
	}
	return routes.browser.authorizeRequest(writer, request)
}

func (routes ownerWaveTwoRoutes) validGETHeaders(writer http.ResponseWriter, request *http.Request) bool {
	if !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return false
	}
	origins := request.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return false
	}
	return true
}

func (routes ownerWaveTwoRoutes) cursor(request *http.Request) (string, bool) {
	query := request.URL.Query()
	if len(query) == 0 {
		return "", true
	}
	values, ok := query["cursor"]
	if !ok || len(query) != 1 || len(values) != 1 || values[0] == "" || !utf8.ValidString(values[0]) || uint64(len([]byte(values[0]))) > routes.config.CursorUTF8Bytes {
		return "", false
	}
	return values[0], true
}

func (routes ownerWaveTwoRoutes) writeBoundedJSON(writer http.ResponseWriter, value any) {
	var emitted bytes.Buffer
	encoder := json.NewEncoder(&emitted)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		writeFailure(writer, FailureSet{Dependency: ownerread.ErrUnavailable})
		return
	}
	if uint64(emitted.Len()) > routes.config.ResponseBytes { // #nosec G115 -- bytes.Buffer length is non-negative.
		writeFailure(writer, FailureSet{Dependency: ownerread.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(emitted.Bytes())
}

func (routes ownerWaveTwoRoutes) writeReadFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ownerread.ErrInvalidInput):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, ownerread.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, ownerread.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

var policySectionSchema = strictObject{fields: map[string]strictRule{
	"admission": {kind: strictString}, "allowed": {kind: strictStringArray}, "required": {kind: strictStringArray}, "prohibited": {kind: strictStringArray},
}, required: required("admission", "allowed", "required", "prohibited")}

var policyActivationSchema = strictObject{fields: map[string]strictRule{
	"expectedRevision": {kind: strictNumber}, "formulae": {kind: strictObjectKind, object: policySectionSchema}, "casks": {kind: strictObjectKind, object: policySectionSchema}, "administratorContact": {kind: strictNullableObjectKind, object: strictObject{fields: map[string]strictRule{"email": {kind: strictString}}, required: required("email")}},
}, required: required("expectedRevision", "formulae", "casks")}

func decodePolicyActivation(raw []byte) (uint64, policy.AuthoringInput, error) {
	fields, err := decodeStrictObject(raw, policyActivationSchema)
	if err != nil {
		return 0, policy.AuthoringInput{}, err
	}
	var expected uint64
	if json.Unmarshal(fields["expectedRevision"], &expected) != nil {
		return 0, policy.AuthoringInput{}, errInvalidRequest
	}
	formulae, err := decodePolicySection(fields["formulae"])
	if err != nil {
		return 0, policy.AuthoringInput{}, err
	}
	casks, err := decodePolicySection(fields["casks"])
	if err != nil {
		return 0, policy.AuthoringInput{}, err
	}
	administratorContact, err := decodeAdministratorContact(fields["administratorContact"])
	if err != nil {
		return 0, policy.AuthoringInput{}, err
	}
	input, err := policy.NewAuthoringInputWithTermsAndAdministratorContact(formulae, casks, nil, nil, nil, administratorContact)
	return expected, input, err
}

func decodeAdministratorContact(raw json.RawMessage) (*protocol.EffectivePolicyBundleV2AdministratorContact, error) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}
	fields, err := decodeStrictObject(raw, policyActivationSchema.fields["administratorContact"].object)
	if err != nil {
		return nil, err
	}
	var email string
	if json.Unmarshal(fields["email"], &email) != nil {
		return nil, errInvalidRequest
	}
	return &protocol.EffectivePolicyBundleV2AdministratorContact{Email: email}, nil
}

func decodePolicySection(raw json.RawMessage) (protocol.EffectivePolicySectionV2, error) {
	fields, err := decodeStrictObject(raw, policySectionSchema)
	if err != nil {
		return protocol.EffectivePolicySectionV2{}, err
	}
	var admission string
	var allowed, requiredValues, prohibited []string
	if json.Unmarshal(fields["admission"], &admission) != nil || json.Unmarshal(fields["allowed"], &allowed) != nil || json.Unmarshal(fields["required"], &requiredValues) != nil || json.Unmarshal(fields["prohibited"], &prohibited) != nil || allowed == nil || requiredValues == nil || prohibited == nil {
		return protocol.EffectivePolicySectionV2{}, errInvalidRequest
	}
	return protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2(admission), Allowed: allowed, Required: requiredValues, Prohibited: prohibited}, nil
}

func writeActivationFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, policy.ErrActivationInvalid):
		writeFailure(writer, FailureSet{Schema: err})
	case errors.Is(err, policy.ErrActivationForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, policy.ErrActivationConflict):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
