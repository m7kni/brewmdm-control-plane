package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/remediation"
)

type RemediationService interface {
	List(context.Context, auth.Session) (remediation.Settings, error)
	SetGlobal(context.Context, auth.Session, remediation.GlobalControls) error
	SetRing(context.Context, auth.Session, remediation.Ring, bool, uint64, uint64, int64) error
	ClearFailureHalt(context.Context, auth.Session) error
	SetPromotion(context.Context, auth.Session, remediation.Ring, bool, string) error
	SetPackageExcluded(context.Context, auth.Session, string, bool) error
	SetGroupExcluded(context.Context, auth.Session, string, bool) error
}
type RemediationRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        RemediationService
	ExpectedOrigin string
}

func MountRemediationRoutes(router chi.Router, config *RemediationRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("remediation route dependencies are required")
	}
	r := remediationRoutes{config: *config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/remediation", agentOperation{authz.RemediationManage, r.list})
	router.Method(http.MethodPut, "/api/v1/remediation/global", agentOperation{authz.RemediationManage, r.global})
	router.Method(http.MethodPut, "/api/v1/remediation/rings/{ring}", agentOperation{authz.RemediationManage, r.ring})
	router.Method(http.MethodPut, "/api/v1/remediation/promotions/{ring}", agentOperation{authz.RemediationManage, r.promotion})
	router.Method(http.MethodPut, "/api/v1/remediation/package-exclusions", agentOperation{authz.RemediationManage, r.packageExclusion})
	router.Method(http.MethodPut, "/api/v1/remediation/group-exclusions", agentOperation{authz.RemediationManage, r.groupExclusion})
	router.Method(http.MethodPost, "/api/v1/remediation/failure-halt/clear", agentOperation{authz.RemediationManage, r.clearFailureHalt})
	return nil
}
func (r remediationRoutes) promotion(w http.ResponseWriter, q *http.Request) {
	fields, ok := r.body(w, q, strictObject{fields: map[string]strictRule{"enabled": {kind: strictBoolean}, "reason": {kind: strictString}}, required: required("enabled", "reason")})
	if !ok {
		return
	}
	var enabled bool
	var reason string
	if json.Unmarshal(fields["enabled"], &enabled) != nil || json.Unmarshal(fields["reason"], &reason) != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := r.browser.authorizeRequest(w, q)
	if !ok {
		return
	}
	if e := r.config.Service.SetPromotion(q.Context(), s, remediation.Ring(chi.URLParam(q, "ring")), enabled, reason); e != nil {
		r.failure(w, e)
		return
	}
	r.noContent(w)
}
func (r remediationRoutes) packageExclusion(w http.ResponseWriter, q *http.Request) {
	fields, ok := r.body(w, q, strictObject{fields: map[string]strictRule{"identity": {kind: strictString}, "excluded": {kind: strictBoolean}}, required: required("identity", "excluded")})
	if !ok {
		return
	}
	var identity string
	var excluded bool
	if json.Unmarshal(fields["identity"], &identity) != nil || json.Unmarshal(fields["excluded"], &excluded) != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := r.browser.authorizeRequest(w, q)
	if !ok {
		return
	}
	if e := r.config.Service.SetPackageExcluded(q.Context(), s, identity, excluded); e != nil {
		r.failure(w, e)
		return
	}
	r.noContent(w)
}
func (r remediationRoutes) groupExclusion(w http.ResponseWriter, q *http.Request) {
	fields, ok := r.body(w, q, strictObject{fields: map[string]strictRule{"groupId": {kind: strictString}, "excluded": {kind: strictBoolean}}, required: required("groupId", "excluded")})
	if !ok {
		return
	}
	var groupID string
	var excluded bool
	if json.Unmarshal(fields["groupId"], &groupID) != nil || json.Unmarshal(fields["excluded"], &excluded) != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := r.browser.authorizeRequest(w, q)
	if !ok {
		return
	}
	if e := r.config.Service.SetGroupExcluded(q.Context(), s, groupID, excluded); e != nil {
		r.failure(w, e)
		return
	}
	r.noContent(w)
}
func (r remediationRoutes) clearFailureHalt(w http.ResponseWriter, q *http.Request) {
	if !r.browser.validSchemaRequest(q) || !emptyBody(q) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := r.browser.authorizeRequest(w, q)
	if !ok {
		return
	}
	if e := r.config.Service.ClearFailureHalt(q.Context(), s); e != nil {
		r.failure(w, e)
		return
	}
	r.noContent(w)
}
func (r remediationRoutes) noContent(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

type remediationRoutes struct {
	config  RemediationRoutesConfig
	browser ownerEnrollmentRoutes
}

func (r remediationRoutes) list(w http.ResponseWriter, q *http.Request) {
	if !r.validRead(q) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := r.browser.authorizeRequest(w, q)
	if !ok {
		return
	}
	v, e := r.config.Service.List(q.Context(), s)
	if e != nil {
		r.failure(w, e)
		return
	}
	if v.Items == nil {
		v.Items = []remediation.RingView{}
	}
	if v.PromotedRings == nil {
		v.PromotedRings = []remediation.Ring{}
	}
	if v.ExcludedPackages == nil {
		v.ExcludedPackages = []string{}
	}
	if v.ExcludedGroupIDs == nil {
		v.ExcludedGroupIDs = []string{}
	}
	writeNoStoreJSON(w, http.StatusOK, v)
}
func (r remediationRoutes) global(w http.ResponseWriter, q *http.Request) {
	fields, ok := r.body(w, q, strictObject{fields: map[string]strictRule{"enabled": {kind: strictBoolean}, "minimumSeverity": {kind: strictString}, "minimumConfidence": {kind: strictNumber}, "minimumDwellSeconds": {kind: strictNumber}, "maximumEvidenceAgeSeconds": {kind: strictNumber}, "remediateKnownExploited": {kind: strictBoolean}, "manualHalted": {kind: strictBoolean}, "expectedRevision": {kind: strictNumber}}, required: required("enabled", "minimumSeverity", "minimumConfidence", "minimumDwellSeconds", "maximumEvidenceAgeSeconds", "remediateKnownExploited", "manualHalted", "expectedRevision")})
	if !ok {
		return
	}
	var input remediation.GlobalControls
	if json.Unmarshal(fields["enabled"], &input.Enabled) != nil || json.Unmarshal(fields["minimumSeverity"], &input.MinimumSeverity) != nil || json.Unmarshal(fields["minimumConfidence"], &input.MinimumConfidence) != nil || json.Unmarshal(fields["minimumDwellSeconds"], &input.MinimumDwellSeconds) != nil || json.Unmarshal(fields["maximumEvidenceAgeSeconds"], &input.MaximumEvidenceAgeSeconds) != nil || json.Unmarshal(fields["remediateKnownExploited"], &input.RemediateKnownExploited) != nil || json.Unmarshal(fields["manualHalted"], &input.ManualHalted) != nil || json.Unmarshal(fields["expectedRevision"], &input.ExpectedRevision) != nil || input.ExpectedRevision < 0 {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := r.browser.authorizeRequest(w, q)
	if !ok {
		return
	}
	if e := r.config.Service.SetGlobal(q.Context(), s, input); e != nil {
		r.failure(w, e)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
func (r remediationRoutes) ring(w http.ResponseWriter, q *http.Request) {
	fields, ok := r.body(w, q, strictObject{fields: map[string]strictRule{"enabled": {kind: strictBoolean}, "waveLimit": {kind: strictNumber}, "rateWindowSeconds": {kind: strictNumber}, "expectedRevision": {kind: strictNumber}}, required: required("enabled", "waveLimit", "rateWindowSeconds", "expectedRevision")})
	if !ok {
		return
	}
	var enabled bool
	var limit, window uint64
	var expectedRevision int64
	if json.Unmarshal(fields["enabled"], &enabled) != nil || json.Unmarshal(fields["waveLimit"], &limit) != nil || json.Unmarshal(fields["rateWindowSeconds"], &window) != nil || json.Unmarshal(fields["expectedRevision"], &expectedRevision) != nil || expectedRevision < 0 {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	s, ok := r.browser.authorizeRequest(w, q)
	if !ok {
		return
	}
	if e := r.config.Service.SetRing(q.Context(), s, remediation.Ring(chi.URLParam(q, "ring")), enabled, limit, window, expectedRevision); e != nil {
		r.failure(w, e)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
func (r remediationRoutes) body(w http.ResponseWriter, q *http.Request, s strictObject) (map[string]json.RawMessage, bool) {
	if !r.browser.validSchemaRequest(q) || headerPresent(q, "Content-Encoding") || headerPresent(q, "Idempotency-Key") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return nil, false
	}
	return r.browser.strictBody(w, q, s)
}
func (r remediationRoutes) validRead(q *http.Request) bool {
	return q.URL.RawQuery == "" && !headerPresent(q, "Content-Type") && !headerPresent(q, "Content-Encoding") && !headerPresent(q, "Idempotency-Key") && ownerTransportHeader(q, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(q, "Sec-Fetch-Mode", "cors")
}
func (r remediationRoutes) failure(w http.ResponseWriter, e error) {
	if errors.Is(e, remediation.ErrForbidden) {
		writeNoStoreJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	if errors.Is(e, remediation.ErrInvalid) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	if errors.Is(e, remediation.ErrConflict) {
		writeNoStoreJSON(w, http.StatusConflict, map[string]string{"error": "conflict"})
		return
	}
	writeFailure(w, FailureSet{Dependency: e})
}
