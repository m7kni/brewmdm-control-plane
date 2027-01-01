package httpapi

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
)

// MDMEnrolmentLifecycleService resolves fresh native Owner authority in each
// transaction; the browser never supplies a trusted role or freshness flag.
// Issue also accepts an admitted agent credential that carries the enrolment
// profile capability, which the service rechecks; Retire, Release and
// EndFirstEnrolmentHold do not.
type MDMEnrolmentLifecycleService interface {
	ApproveRebind(context.Context, enrolmentlife.IssueRequest, uuid.UUID, uuid.UUID) error
	ListIssued(context.Context, auth.Session) ([]enrolmentlife.IssuedProfile, error)
	Issue(context.Context, enrolmentlife.IssueRequest) (enrolmentlife.IssueResult, error)
	RenewIdentity(context.Context, enrolmentlife.IssueRequest, uuid.UUID) (uuid.UUID, error)
	Retire(context.Context, enrolmentlife.RetirementRequest) (enrolmentlife.RetirementReceipt, error)
	Release(context.Context, enrolmentlife.ReleaseRequest) (enrolmentlife.ReleaseReceipt, error)
	EndFirstEnrolmentHold(context.Context, enrolmentlife.HoldEndRequest) (enrolmentlife.HoldEndReceipt, error)
}
type MDMEnrolmentLifecycleRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        MDMEnrolmentLifecycleService
	Links          MDMEnrolmentLinkService
	ExpectedOrigin string
}

func MountMDMEnrolmentLifecycleRoutes(router chi.Router, config MDMEnrolmentLifecycleRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("MDM enrolment routes require browser sessions, lifecycle authority, and HTTPS origin")
	}
	routes := mdmEnrolmentLifecycleRoutes{browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}, service: config.Service}
	router.Method(http.MethodGet, "/api/v1/mdm/enrolment-profiles", agentOperation{authz.IdentityManage, routes.listIssued})
	router.Method(http.MethodPost, "/api/v1/mdm/enrolment-profiles", grantedAgentOperation{agentOperation{authz.IdentityManage, routes.issue}, apitoken.AgentEnrolmentProfiles})
	router.Method(http.MethodPost, "/api/v1/mdm/enrolment-identity-renewals", agentOperation{authz.IdentityManage, routes.renewIdentity})
	router.Method(http.MethodPost, "/api/v1/mdm/enrolment-retirements", agentOperation{authz.IdentityManage, routes.retire})
	router.Method(http.MethodPost, "/api/v1/mdm/enrolment-channel-releases", agentOperation{authz.IdentityManage, routes.release})
	router.Method(http.MethodPost, "/api/v1/mdm/enrolment-hold-ends", agentOperation{authz.IdentityManage, routes.endHold})
	router.Post(mdmRebindApprovalPath, routes.approveRebind)
	return nil
}

type mdmEnrolmentLifecycleRoutes struct {
	browser ownerEnrollmentRoutes
	service MDMEnrolmentLifecycleService
}

var mdmRetirementSchema = strictObject{fields: map[string]strictRule{"enrolmentId": {kind: strictString}}, required: required("enrolmentId")}

var mdmChannelLifecycleSchema = strictObject{fields: map[string]strictRule{
	"enrolmentId": {kind: strictString},
	"receiptOnly": {kind: strictBoolean},
}, required: required("enrolmentId")}

// A hold end names the issued profile whose refused identity waits on it.
var mdmHoldEndSchema = strictObject{fields: map[string]strictRule{"issuanceId": {kind: strictString}}, required: required("issuanceId")}

// The issuance body names the platform the downloaded profile is for.
var mdmProfileIssueSchema = strictObject{fields: map[string]strictRule{"platform": {kind: strictString}}, required: required("platform")}

type mdmLifecycleRequestKind int

const (
	mdmLifecycleIssue mdmLifecycleRequestKind = iota
	mdmLifecycleRetire
	mdmLifecycleRelease
	mdmLifecycleHoldEnd
	mdmLifecycleRenew
	mdmLifecycleApproveRebind
)

const mdmRebindApprovalPath = "/api/v1/mdm/enrolment-rebind-requests/{requestId}/approve"

func (r mdmEnrolmentLifecycleRoutes) approveRebind(w http.ResponseWriter, req *http.Request) {
	request, enrolment, ok := r.request(w, req, mdmLifecycleApproveRebind)
	if !ok {
		return
	}
	raw := chi.URLParam(req, "requestId")
	if !canonicalid.Valid(raw) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, agent := auth.AdmittedAgent(req.Context()); agent || request.SessionID == uuid.Nil {
		writeMDMEnrolmentLifecycleFailure(w, enrolmentlife.ErrForbidden)
		return
	}
	if err := r.service.ApproveRebind(req.Context(), request, enrolment, uuid.MustParse(raw)); err != nil {
		writeMDMEnrolmentLifecycleFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"schemaVersion": 1, "requestId": raw})
}

var mdmRenewSchema = strictObject{fields: map[string]strictRule{"enrolmentId": {kind: strictString}, "expectedIdentity": {kind: strictString}, "targetProtocol": {kind: strictString}}, required: required("enrolmentId", "expectedIdentity", "targetProtocol")}

func (r mdmEnrolmentLifecycleRoutes) renewIdentity(w http.ResponseWriter, req *http.Request) {
	request, id, ok := r.request(w, req, mdmLifecycleRenew)
	if !ok {
		return
	}
	commandID, err := r.service.RenewIdentity(req.Context(), request, id)
	if err != nil {
		writeMDMEnrolmentLifecycleFailure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"schemaVersion": 1, "commandId": commandID})
}

func (r mdmEnrolmentLifecycleRoutes) request(w http.ResponseWriter, req *http.Request, kind mdmLifecycleRequestKind) (enrolmentlife.IssueRequest, uuid.UUID, bool) {
	retire := kind != mdmLifecycleIssue
	w.Header().Set("Cache-Control", "no-store")
	if !r.browser.validSchemaRequest(req) || req.URL.RawQuery != "" || req.URL.ForceQuery || len(req.Header.Values("Authorization")) != 0 || len(req.Header.Values("Content-Encoding")) != 0 || req.Body == nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return enrolmentlife.IssueRequest{}, uuid.Nil, false
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, 4097))
	defer clear(body)
	schema, targetField := mdmProfileIssueSchema, ""
	switch kind {
	case mdmLifecycleRenew:
		schema, targetField = mdmRenewSchema, "enrolmentId"
	case mdmLifecycleRetire, mdmLifecycleRelease:
		schema, targetField = mdmChannelLifecycleSchema, "enrolmentId"
	case mdmLifecycleApproveRebind:
		schema, targetField = mdmRetirementSchema, "enrolmentId"
	case mdmLifecycleHoldEnd:
		schema, targetField = mdmHoldEndSchema, "issuanceId"
	}
	fields, decodeErr := decodeStrictObject(body, schema)
	key, ok := exactNonEmptyVisibleHeader(req, "Idempotency-Key")
	if err != nil || len(body) > 4096 || decodeErr != nil || !ok || len(key) < 16 || len(key) > 128 {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return enrolmentlife.IssueRequest{}, uuid.Nil, false
	}
	var target uuid.UUID
	var selector *uuid.UUID
	var platform enrol.Platform
	if !retire {
		var text string
		if json.Unmarshal(fields["platform"], &text) != nil || !enrol.Platform(text).Valid() {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return enrolmentlife.IssueRequest{}, uuid.Nil, false
		}
		platform = enrol.Platform(text)
	}
	if retire {
		var text string
		if json.Unmarshal(fields[targetField], &text) != nil || !canonicalid.Valid(text) {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return enrolmentlife.IssueRequest{}, uuid.Nil, false
		}
		target = uuid.MustParse(text)
		selector = &target
	}
	var expected [32]byte
	if kind == mdmLifecycleRenew {
		var protocol, revision string
		if json.Unmarshal(fields["targetProtocol"], &protocol) != nil || protocol != "acme" || json.Unmarshal(fields["expectedIdentity"], &revision) != nil || len(revision) != 64 || strings.ToLower(revision) != revision {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return enrolmentlife.IssueRequest{}, uuid.Nil, false
		}
		if _, err := hex.Decode(expected[:], []byte(revision)); err != nil || expected == [32]byte{} {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return enrolmentlife.IssueRequest{}, uuid.Nil, false
		}
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return enrolmentlife.IssueRequest{}, uuid.Nil, false
	}
	owner, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		writeFailure(w, FailureSet{Authorization: enrolmentlife.ErrForbidden})
		return enrolmentlife.IssueRequest{}, uuid.Nil, false
	}
	digest, fingerprint := enrolmentlife.Digests(key, selector)
	switch kind {
	case mdmLifecycleRenew:
		digest, fingerprint = auth.OperationDigest(session, "brewmdm.ota-renewal/v1:"+key), expected
	case mdmLifecycleRelease:
		digest, fingerprint = enrolmentlife.ReleaseDigests(key, target)
	case mdmLifecycleHoldEnd:
		digest, fingerprint = enrolmentlife.HoldEndDigests(key, target)
	}
	if retire && kind != mdmLifecycleRenew && session.AgentGrant != nil {
		digest = auth.OperationDigest(session, string(digest[:]))
	}
	return enrolmentlife.IssueRequest{OwnerUserID: owner, SessionID: sessionID, IdempotencyDigest: digest, RequestFingerprint: fingerprint, Platform: platform, ReceiptOnly: string(fields["receiptOnly"]) == "true"}, target, true
}

func (r mdmEnrolmentLifecycleRoutes) listIssued(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !validOwnerOrAgentGET(req, r.browser.expectedOrigin) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := r.browser.authorizeRequest(w, req)
	if !ok {
		return
	}
	profiles, err := r.service.ListIssued(req.Context(), session)
	if err != nil {
		writeMDMEnrolmentLifecycleFailure(w, err)
		return
	}
	if profiles == nil {
		profiles = []enrolmentlife.IssuedProfile{}
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion int                           `json:"schemaVersion"`
		Profiles      []enrolmentlife.IssuedProfile `json:"profiles"`
	}{1, profiles})
}

func (r mdmEnrolmentLifecycleRoutes) issue(w http.ResponseWriter, req *http.Request) {
	request, _, ok := r.request(w, req, mdmLifecycleIssue)
	if !ok {
		return
	}
	result, err := r.service.Issue(req.Context(), request)
	defer clear(result.Profile)
	if err != nil {
		writeMDMEnrolmentLifecycleFailure(w, err)
		return
	}
	if !result.Valid() || result.Receipt.IssuedByOwnerUserID != request.OwnerUserID || result.Platform != request.Platform {
		writeFailure(w, FailureSet{Dependency: errInvalidRequest})
		return
	}
	status := http.StatusCreated
	if result.Delivery == "not-reissued" {
		status = http.StatusOK
	}
	writeNoStoreJSON(w, status, result)
}
func (r mdmEnrolmentLifecycleRoutes) retire(w http.ResponseWriter, req *http.Request) {
	request, target, ok := r.request(w, req, mdmLifecycleRetire)
	if !ok {
		return
	}
	receipt, err := r.service.Retire(req.Context(), enrolmentlife.RetirementRequest{IssueRequest: request, EnrolmentID: target})
	if err != nil {
		writeMDMEnrolmentLifecycleFailure(w, err)
		return
	}
	if !receipt.Valid() || receipt.RetiredByOwnerUserID != request.OwnerUserID || receipt.TargetEnrolmentID != target {
		writeFailure(w, FailureSet{Dependency: errInvalidRequest})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion int                             `json:"schemaVersion"`
		Receipt       enrolmentlife.RetirementReceipt `json:"receipt"`
	}{1, receipt})
}
func (r mdmEnrolmentLifecycleRoutes) release(w http.ResponseWriter, req *http.Request) {
	request, target, ok := r.request(w, req, mdmLifecycleRelease)
	if !ok {
		return
	}
	receipt, err := r.service.Release(req.Context(), enrolmentlife.ReleaseRequest{IssueRequest: request, EnrolmentID: target})
	if err != nil {
		writeMDMEnrolmentLifecycleFailure(w, err)
		return
	}
	if !receipt.Valid() || receipt.ReleasedByOwnerUserID != request.OwnerUserID || receipt.TargetEnrolmentID != target {
		writeFailure(w, FailureSet{Dependency: errInvalidRequest})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion int                          `json:"schemaVersion"`
		Receipt       enrolmentlife.ReleaseReceipt `json:"receipt"`
	}{1, receipt})
}
func (r mdmEnrolmentLifecycleRoutes) endHold(w http.ResponseWriter, req *http.Request) {
	request, target, ok := r.request(w, req, mdmLifecycleHoldEnd)
	if !ok {
		return
	}
	receipt, err := r.service.EndFirstEnrolmentHold(req.Context(), enrolmentlife.HoldEndRequest{IssueRequest: request, IssuanceID: target})
	if err != nil {
		writeMDMEnrolmentLifecycleFailure(w, err)
		return
	}
	if !receipt.Valid() || receipt.EndedByOwnerUserID != request.OwnerUserID || receipt.TargetIssuanceID != target {
		writeFailure(w, FailureSet{Dependency: errInvalidRequest})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		SchemaVersion int                          `json:"schemaVersion"`
		Receipt       enrolmentlife.HoldEndReceipt `json:"receipt"`
	}{1, receipt})
}
func writeMDMEnrolmentLifecycleFailure(w http.ResponseWriter, err error) {
	var limited *enrolmentlife.RateLimitedError
	switch {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.RetryAfter))
		writeFailure(w, FailureSet{Budget: err})
	case errors.Is(err, enrolmentlife.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, enrolmentlife.ErrConflict):
		writeFailure(w, FailureSet{State: err})
	default:
		writeFailure(w, FailureSet{Dependency: errInvalidRequest})
	}
}
