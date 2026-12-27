package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

// PostureService evaluates device posture and holds Owner exceptions. The
// implementation re-authorises the live session in each transaction. Nothing
// it does contacts a device or acts on a verdict.
type PostureService interface {
	FleetPage(context.Context, auth.Session, posture.FleetQuery) (posture.FleetView, error)
	Device(context.Context, auth.Session, string) (posture.DeviceView, error)
	Grant(context.Context, auth.Session, posture.GrantRequest) (posture.ExceptionRecord, error)
	Revoke(context.Context, auth.Session, string, string) (posture.ExceptionRecord, error)
	SetRuleSwitch(ctx context.Context, session auth.Session, policyID, ruleID string, switchedOff bool) (posture.RuleSwitch, error)
	SetIOSUpdateDelay(ctx context.Context, session auth.Session, delayDays int) (posture.IOSUpdateDelaySetting, error)
	SetMacOSUpdateDelay(ctx context.Context, session auth.Session, delayDays int) (posture.UpdateDelaySetting, error)
	PreviewCohort(context.Context, auth.Session, string) (posture.CohortPreview, error)
	GrantCohort(context.Context, auth.Session, posture.CohortGrantRequest) (posture.CohortExceptionRecord, error)
	RevokeCohort(context.Context, auth.Session, string) (posture.CohortExceptionRecord, error)
	ListCheckPolicies(context.Context, auth.Session) (posture.CheckPolicyList, error)
	CheckPolicy(context.Context, auth.Session, string) (posture.CheckPolicyDetail, error)
	CreateCheckPolicy(context.Context, auth.Session, posture.CheckPolicyRequest) (posture.CheckPolicy, error)
	UpdateCheckPolicy(context.Context, auth.Session, string, posture.CheckPolicyRequest) (posture.CheckPolicy, error)
	RetireCheckPolicy(context.Context, auth.Session, string, int) (posture.CheckPolicy, error)
}

type PostureRoutesConfig struct {
	Sessions OwnerEnrollmentSessions
	Service  PostureService
	// Benchmarks, when set, adds the security benchmark routes.
	Benchmarks     BenchmarkService
	ExpectedOrigin string
	// Limits and ResponseBytes zero load the embedded limits files.
	Limits        adminapi.PostureLimits
	ResponseBytes uint64
}

const (
	postureDevicesPath    = "/api/v1/posture/devices"
	postureDevicePath     = "/api/v1/posture/devices/{enrolmentId}"
	postureExceptionsPath = "/api/v1/posture/devices/{enrolmentId}/exceptions"
	postureRevokePath     = "/api/v1/posture/devices/{enrolmentId}/exceptions/{exceptionId}/revoke"
	postureSwitchPath     = "/api/v1/posture/policies/{policyId}/rules/{ruleId}/switch"
	postureIOSDelayPath   = "/api/v1/posture/ios-update-delay"
	postureMacOSDelayPath = "/api/v1/posture/macos-update-delay"

	postureCohortPreviewPath    = "/api/v1/posture/cohort-exceptions/preview/{groupId}"
	postureCohortExceptionsPath = "/api/v1/posture/cohort-exceptions"
	postureCohortRevokePath     = "/api/v1/posture/cohort-exceptions/{exceptionId}/revoke"
)

// postureExpiryLayout is the only accepted exception expiry form: UTC, whole
// seconds, no offset.
const postureExpiryLayout = "2006-01-02T15:04:05Z"

func MountPostureRoutes(router chi.Router, config PostureRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("posture routes require browser sessions, a service, and an HTTPS origin")
	}
	if config.Limits.FactMaxAge == 0 {
		limits, err := adminapi.PostureLimitsV1()
		if err != nil {
			return err
		}
		config.Limits = limits
	}
	if config.ResponseBytes == 0 {
		limits, err := adminapi.LimitsV1()
		if err != nil {
			return err
		}
		config.ResponseBytes = limits.ResponseBytes
	}
	routes := postureRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, postureDevicesPath, agentOperation{authz.FleetRead, routes.fleet})
	router.Method(http.MethodGet, postureDevicePath, agentOperation{authz.FleetRead, routes.device})
	router.Method(http.MethodPost, postureExceptionsPath, agentOperation{authz.IdentityManage, routes.grant})
	router.Method(http.MethodPost, postureRevokePath, agentOperation{authz.IdentityManage, routes.revoke})
	router.Method(http.MethodPost, postureSwitchPath, agentOperation{authz.IdentityManage, routes.switchRule})
	router.Method(http.MethodPost, postureIOSDelayPath, agentOperation{authz.OperationsCreate, routes.setIOSUpdateDelay})
	router.Method(http.MethodPost, postureMacOSDelayPath, agentOperation{authz.OperationsCreate, routes.setMacOSUpdateDelay})
	router.Method(http.MethodGet, postureCohortPreviewPath, agentOperation{authz.FleetRead, routes.previewCohort})
	router.Method(http.MethodPost, postureCohortExceptionsPath, agentOperation{authz.IdentityManage, routes.grantCohort})
	router.Method(http.MethodPost, postureCohortRevokePath, agentOperation{authz.IdentityManage, routes.revokeCohort})
	routes.mountCheckPolicies(router)
	routes.mountBenchmarks(router)
	return nil
}

type postureRoutes struct {
	config  PostureRoutesConfig
	browser ownerEnrollmentRoutes
}

var postureGrantSchema = strictObject{
	fields:   map[string]strictRule{"ruleId": {kind: strictString}, "expiresAt": {kind: strictString}},
	required: required("ruleId", "expiresAt"),
}

var postureCohortGrantSchema = strictObject{
	fields:   map[string]strictRule{"groupId": {kind: strictString}, "groupRevision": {kind: strictNumber}, "policyId": {kind: strictString}, "ruleId": {kind: strictString}, "expiresAt": {kind: strictString}},
	required: required("groupId", "groupRevision", "policyId", "ruleId", "expiresAt"),
}

var postureRevokeSchema = strictObject{fields: map[string]strictRule{}, required: map[string]struct{}{}}

var postureIOSDelaySchema = strictObject{fields: map[string]strictRule{"delayDays": {kind: strictNumber}}, required: required("delayDays")}

var postureSwitchSchema = strictObject{fields: map[string]strictRule{"switchedOff": {kind: strictBoolean}}, required: required("switchedOff")}

// validGET is the owner GET contract: same-origin Fetch Metadata, no body,
// query, Content-Type, Content-Encoding or Idempotency-Key. The CSRF header and
// cookie are checked by authorizeRequest, GET included.
func (r postureRoutes) validGET(request *http.Request) bool {
	return request != nil && request.URL.RawQuery == "" && !request.URL.ForceQuery && r.validGETTransport(request)
}

func (r postureRoutes) validGETTransport(request *http.Request) bool {
	if !emptyBody(request) || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") ||
		headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") ||
		headerPresent(request, "Authorization") {
		return false
	}
	origins := request.Header.Values("Origin")
	return len(origins) <= 1 && (len(origins) == 0 || origins[0] == r.config.ExpectedOrigin)
}

// validMutation checks the mutation headers. A grant is refused while the rule
// already has a live exception and a revocation is one-way, so a retry is a
// 409, never a duplicate: both routes reject an Idempotency-Key.
func (r postureRoutes) validMutation(request *http.Request) bool {
	return request != nil && request.URL.RawQuery == "" && !request.URL.ForceQuery && !headerPresent(request, "Content-Encoding") && !headerPresent(request, "Authorization") &&
		!headerPresent(request, "Idempotency-Key") && r.browser.validSchemaRequest(request)
}

func (r postureRoutes) failure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, posture.ErrInvalidInput):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, posture.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, posture.ErrNotFound):
		writeFailure(w, FailureSet{Resource: err})
	case errors.Is(err, posture.ErrConflict):
		writeFailure(w, FailureSet{State: err})
	default:
		writeFailure(w, FailureSet{Dependency: errInvalidRequest})
	}
}

// postureBounds states the bounds the server applied, so the console renders
// the same ones: the periods the verdicts were judged under, and the limits
// file's exception maximum.
type postureBounds struct {
	FactMaxAgeSeconds          int64 `json:"factMaxAgeSeconds"`
	OfflineNonCompliantSeconds int64 `json:"offlineNonCompliantSeconds"`
	ExceptionMaximumSeconds    int64 `json:"exceptionMaximumSeconds"`
}

func (r postureRoutes) bounds(applied posture.Limits) postureBounds {
	return postureBounds{
		FactMaxAgeSeconds:          int64(applied.FactMaxAge / time.Second),
		OfflineNonCompliantSeconds: int64(applied.OfflineNonCompliant / time.Second),
		ExceptionMaximumSeconds:    int64(r.config.Limits.ExceptionMaximum / time.Second),
	}
}

// writeBounded refuses a body beyond the Owner API response bound instead of
// truncating it.
func (r postureRoutes) writeBounded(w http.ResponseWriter, value any) {
	encoded, err := json.Marshal(value)
	if err != nil || uint64(len(encoded)) > r.config.ResponseBytes {
		writeFailure(w, FailureSet{Dependency: errInvalidRequest})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, json.RawMessage(encoded))
}

// fleetQuery reads the page a fleet read asks for: at most one cursor, the
// last enrolment id already listed, and one limit. The device list can
// narrow evaluation to a bounded union of endpoints and enrolments.
func (r postureRoutes) fleetQuery(request *http.Request) (posture.FleetQuery, FailureSet, bool) {
	values, ok := closedQuery(request, []string{"deviceId", "enrolmentId"}, "cursor", "limit")
	if !ok || !r.validGETTransport(request) {
		return posture.FleetQuery{}, FailureSet{Schema: errInvalidRequest}, false
	}
	query := posture.FleetQuery{Cursor: values.Get("cursor")}
	if n := len(values["deviceId"]) + len(values["enrolmentId"]); n > 0 {
		if uint64(n) > r.config.Limits.FleetDevices {
			return posture.FleetQuery{}, FailureSet{Schema: errInvalidRequest}, false
		}
		query.Selection = &posture.FleetSelection{}
		for _, key := range []string{"deviceId", "enrolmentId"} {
			for _, value := range values[key] {
				id, err := canonicalid.Read(value)
				if err != nil {
					return posture.FleetQuery{}, FailureSet{Schema: errInvalidRequest, Parameter: key}, false
				}
				if key == "deviceId" {
					query.Selection.Devices = append(query.Selection.Devices, id)
				} else {
					query.Selection.Enrolments = append(query.Selection.Enrolments, id)
				}
			}
		}
	}
	if values.Has("cursor") && !canonicalid.Valid(query.Cursor) {
		return posture.FleetQuery{}, FailureSet{Schema: errInvalidRequest, Parameter: "cursor"}, false
	}
	if raw := values.Get("limit"); values.Has("limit") {
		limit, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || limit < 1 || limit > r.config.Limits.FleetDevices || strconv.FormatUint(limit, 10) != raw {
			return posture.FleetQuery{}, FailureSet{Schema: errInvalidRequest, Parameter: "limit"}, false
		}
		query.Limit = limit
	}
	return query, FailureSet{}, true
}

func (r postureRoutes) fleet(w http.ResponseWriter, request *http.Request) {
	query, failure, ok := r.fleetQuery(request)
	if !ok {
		writeFailure(w, failure)
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	view, err := r.config.Service.FleetPage(request.Context(), session, query)
	if err != nil {
		r.failure(w, err)
		return
	}
	encode := func() ([]byte, error) {
		return json.Marshal(struct {
			SchemaVersion int `json:"schemaVersion"`
			posture.FleetResponse
			postureBounds
		}{1, posture.NewFleetResponse(view), r.bounds(view.Limits)})
	}
	encoded, err := encode()
	if view.DailyHistory != nil && (err != nil || uint64(len(encoded)) > r.config.ResponseBytes) {
		view.DailyHistory = nil
		encoded, err = encode()
	}
	// How much each device takes depends on its evidence and check policies. A
	// page over the response bound lists fewer devices; the cursor moves back
	// with it, so the next page starts at the first one left out.
	for err == nil && uint64(len(encoded)) > r.config.ResponseBytes && len(view.Devices) > 1 {
		view = view.Prefix(len(view.Devices) / 2)
		encoded, err = encode()
	}
	if err != nil || uint64(len(encoded)) > r.config.ResponseBytes {
		writeFailure(w, FailureSet{Dependency: errInvalidRequest})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, json.RawMessage(encoded))
}

func (r postureRoutes) device(w http.ResponseWriter, request *http.Request) {
	if !r.validGET(request) || !canonicalid.Valid(chi.URLParam(request, "enrolmentId")) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	view, err := r.config.Service.Device(request.Context(), session, chi.URLParam(request, "enrolmentId"))
	if err != nil {
		r.failure(w, err)
		return
	}
	reply := struct {
		SchemaVersion int `json:"schemaVersion"`
		posture.DeviceView
		postureBounds
	}{1, view, r.bounds(view.Limits)}
	encoded, err := json.Marshal(reply)
	if reply.InvalidDeclaration != nil && (err != nil || uint64(len(encoded)) > r.config.ResponseBytes) {
		reply.InvalidDeclaration = nil
		r.writeBounded(w, reply)
		return
	}
	if err != nil || uint64(len(encoded)) > r.config.ResponseBytes {
		writeFailure(w, FailureSet{Dependency: errInvalidRequest})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, json.RawMessage(encoded))
}

func (r postureRoutes) grant(w http.ResponseWriter, request *http.Request) {
	enrolment := chi.URLParam(request, "enrolmentId")
	if !r.validMutation(request) || !canonicalid.Valid(enrolment) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := r.browser.strictBody(w, request, postureGrantSchema)
	if !ok {
		return
	}
	rule, ruleOK := decodeJSONString(fields["ruleId"])
	expiry, expiryOK := decodeJSONString(fields["expiresAt"])
	expiresAt, err := time.Parse(postureExpiryLayout, expiry)
	if !ruleOK || !expiryOK || err != nil || expiresAt.Format(postureExpiryLayout) != expiry {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	record, err := r.config.Service.Grant(request.Context(), session, posture.GrantRequest{EnrolmentID: enrolment, RuleID: rule, ExpiresAt: expiresAt})
	if err != nil {
		r.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion int                     `json:"schemaVersion"`
		Exception     posture.ExceptionRecord `json:"exception"`
	}{1, record})
}

func (r postureRoutes) revoke(w http.ResponseWriter, request *http.Request) {
	enrolment, exception := chi.URLParam(request, "enrolmentId"), chi.URLParam(request, "exceptionId")
	if !r.validMutation(request) || !canonicalid.Valid(enrolment) || !canonicalid.Valid(exception) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, ok := r.browser.strictBody(w, request, postureRevokeSchema); !ok {
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	record, err := r.config.Service.Revoke(request.Context(), session, enrolment, exception)
	if err != nil {
		r.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion int                     `json:"schemaVersion"`
		Exception     posture.ExceptionRecord `json:"exception"`
	}{1, record})
}

func (r postureRoutes) previewCohort(w http.ResponseWriter, request *http.Request) {
	group := chi.URLParam(request, "groupId")
	if !r.validGET(request) || !canonicalid.Valid(group) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	preview, err := r.config.Service.PreviewCohort(request.Context(), session, group)
	if err != nil {
		r.failure(w, err)
		return
	}
	r.writeBounded(w, struct {
		SchemaVersion int `json:"schemaVersion"`
		posture.CohortPreview
	}{1, preview})
}

// grantCohort sets one rule of one policy aside for a device group's members.
func (r postureRoutes) grantCohort(w http.ResponseWriter, request *http.Request) {
	if !r.validMutation(request) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := r.browser.strictBody(w, request, postureCohortGrantSchema)
	if !ok {
		return
	}
	group, groupOK := decodeJSONString(fields["groupId"])
	var revision int64
	revisionOK := json.Unmarshal(fields["groupRevision"], &revision) == nil && revision > 0
	policyID, policyOK := decodeJSONString(fields["policyId"])
	rule, ruleOK := decodeJSONString(fields["ruleId"])
	expiry, expiryOK := decodeJSONString(fields["expiresAt"])
	expiresAt, err := time.Parse(postureExpiryLayout, expiry)
	if !groupOK || !revisionOK || !policyOK || !ruleOK || !expiryOK || err != nil || expiresAt.Format(postureExpiryLayout) != expiry ||
		!canonicalid.Valid(group) || !postureIdentifier.MatchString(policyID) || !postureIdentifier.MatchString(rule) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	record, err := r.config.Service.GrantCohort(request.Context(), session, posture.CohortGrantRequest{GroupID: group, GroupRevision: revision, PolicyID: policyID, RuleID: rule, ExpiresAt: expiresAt})
	if err != nil {
		r.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion int                           `json:"schemaVersion"`
		Exception     posture.CohortExceptionRecord `json:"exception"`
	}{1, record})
}

func (r postureRoutes) revokeCohort(w http.ResponseWriter, request *http.Request) {
	exception := chi.URLParam(request, "exceptionId")
	if !r.validMutation(request) || !canonicalid.Valid(exception) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, ok := r.browser.strictBody(w, request, postureRevokeSchema); !ok {
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	record, err := r.config.Service.RevokeCohort(request.Context(), session, exception)
	if err != nil {
		r.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion int                           `json:"schemaVersion"`
		Exception     posture.CohortExceptionRecord `json:"exception"`
	}{1, record})
}

// switchRule moves one policy rule's Owner switch. The body names only the
// position; the policy and rule are in the path.
func (r postureRoutes) switchRule(w http.ResponseWriter, request *http.Request) {
	policyID, ruleID := chi.URLParam(request, "policyId"), chi.URLParam(request, "ruleId")
	if !r.validMutation(request) || !postureIdentifier.MatchString(policyID) || !postureIdentifier.MatchString(ruleID) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := r.browser.strictBody(w, request, postureSwitchSchema)
	if !ok {
		return
	}
	switchedOff := string(fields["switchedOff"]) == "true"
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	result, err := r.config.Service.SetRuleSwitch(request.Context(), session, policyID, ruleID, switchedOff)
	if err != nil {
		r.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion int                `json:"schemaVersion"`
		Switch        posture.RuleSwitch `json:"switch"`
	}{1, result})
}

// setIOSUpdateDelay sets the Owner's iOS and iPadOS update delay. The body is
// one whole number of days within the limits file's bound.
func (r postureRoutes) setIOSUpdateDelay(w http.ResponseWriter, request *http.Request) {
	if !r.validMutation(request) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := r.browser.strictBody(w, request, postureIOSDelaySchema)
	if !ok {
		return
	}
	var delayDays int
	if json.Unmarshal(fields["delayDays"], &delayDays) != nil || delayDays < 0 || uint64(delayDays) > r.config.Limits.IOSUpdateDelayMaximumDays {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	setting, err := r.config.Service.SetIOSUpdateDelay(request.Context(), session, delayDays)
	if err != nil {
		r.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion  int                           `json:"schemaVersion"`
		IOSUpdateDelay posture.IOSUpdateDelaySetting `json:"iosUpdateDelay"`
	}{1, setting})
}

// setMacOSUpdateDelay sets the Owner's macOS update delay, with the same body
// and bound rule as the iOS delay against the macOS limit.
func (r postureRoutes) setMacOSUpdateDelay(w http.ResponseWriter, request *http.Request) {
	if !r.validMutation(request) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, ok := r.browser.strictBody(w, request, postureIOSDelaySchema)
	if !ok {
		return
	}
	var delayDays int
	if json.Unmarshal(fields["delayDays"], &delayDays) != nil || delayDays < 0 || uint64(delayDays) > r.config.Limits.MacOSUpdateDelayMaximumDays {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, request)
	if !ok {
		return
	}
	setting, err := r.config.Service.SetMacOSUpdateDelay(request.Context(), session, delayDays)
	if err != nil {
		r.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion    int                        `json:"schemaVersion"`
		MacOSUpdateDelay posture.UpdateDelaySetting `json:"macosUpdateDelay"`
	}{1, setting})
}

var postureIdentifier = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
