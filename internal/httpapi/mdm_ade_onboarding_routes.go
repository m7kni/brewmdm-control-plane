package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

type MDMADEOnboardingService interface {
	Status(context.Context, auth.Session) (ade.OnboardingStatus, error)
	Start(context.Context, auth.Session, ade.OnboardingStartRequest, string) (ade.OnboardingStartResult, error)
	Recover(context.Context, auth.Session) (ade.OnboardingStartResult, error)
	Validate(context.Context, auth.Session, string, []byte, string) (ade.OnboardingPreview, error)
	Activate(context.Context, auth.Session, string, ade.OnboardingActivateRequest, string) error
	Abandon(context.Context, auth.Session, string, ade.OnboardingAbandonRequest, string) error
}
type MDMADEOnboardingRoutesConfig struct {
	Enabled        bool
	Sessions       OwnerEnrollmentSessions
	Service        MDMADEOnboardingService
	ExpectedOrigin string
}

func MountMDMADEOnboardingRoutes(router chi.Router, c MDMADEOnboardingRoutesConfig) error {
	if !c.Enabled {
		return nil
	}
	if router == nil || c.Sessions == nil || c.Service == nil || !validHTTPSOrigin(c.ExpectedOrigin) {
		return errors.New("ADE onboarding routes require owner browser dependencies")
	}
	limits, err := ade.OnboardingLimitsV1()
	if err != nil {
		return err
	}
	r := mdmADEOnboardingRoutes{c, ownerEnrollmentRoutes{sessions: c.Sessions, expectedOrigin: c.ExpectedOrigin}, limits}
	router.Method(http.MethodGet, "/api/v1/mdm/ade/onboarding", agentOperation{authz.ManageADECredential, r.status})
	router.Method(http.MethodPost, "/api/v1/mdm/ade/onboarding/start", agentOperation{authz.ManageADECredential, r.start})
	router.Method(http.MethodPost, "/api/v1/mdm/ade/onboarding/recover", agentOperation{authz.ManageADECredential, r.recover})
	router.Method(http.MethodPost, "/api/v1/mdm/ade/onboarding/{id}/validate", agentOperation{authz.ManageADECredential, r.validate})
	router.Method(http.MethodPost, "/api/v1/mdm/ade/onboarding/{id}/activate", agentOperation{authz.ManageADECredential, r.activate})
	router.Method(http.MethodPost, "/api/v1/mdm/ade/onboarding/{id}/abandon", agentOperation{authz.ManageADECredential, r.abandon})
	return nil
}

type mdmADEOnboardingRoutes struct {
	config  MDMADEOnboardingRoutesConfig
	browser ownerEnrollmentRoutes
	limits  ade.OnboardingLimits
}

var adeStartSchema = strictObject{fields: map[string]strictRule{"mode": {kind: strictString}, "rotationReason": {kind: strictString}, "acknowledgePriorKeyIncident": {kind: strictBoolean}}, required: required("mode")}
var adeValidateSchema = strictObject{fields: map[string]strictRule{"p7m": {kind: strictString}}, required: required("p7m")}
var adeActivateSchema = strictObject{fields: map[string]strictRule{"candidateId": {kind: strictString}, "expectedServerUUID": {kind: strictString}, "acknowledgeAccountHintChange": {kind: strictBoolean}}, required: required("candidateId", "expectedServerUUID", "acknowledgeAccountHintChange")}
var adeAbandonSchema = strictObject{fields: map[string]strictRule{"expectedBaseVersion": {kind: strictNullableString}, "acknowledgePortalMayHaveChanged": {kind: strictBoolean}}, required: required("expectedBaseVersion", "acknowledgePortalMayHaveChanged")}

func adeRouteError(w http.ResponseWriter, err error) {
	status := http.StatusServiceUnavailable
	code := "custody-unavailable"
	switch {
	case errors.Is(err, ade.ErrOnboardingInvalid):
		status = 400
		code = "invalid-request"
	case errors.Is(err, ade.ErrOnboardingUploadInvalid):
		status = 400
		code = "upload-invalid"
	case errors.Is(err, ade.ErrOnboardingForbidden):
		status = 403
		code = "forbidden"
	case errors.Is(err, ade.ErrOnboardingPending):
		status = 409
		code = "pending"
	case errors.Is(err, ade.ErrOnboardingStale), errors.Is(err, ade.ErrStaleImport):
		// ErrStaleImport is the credential layer's retryable refusal: the base
		// changed, or an ADE enrolment row is held at the token write.
		status = 409
		code = "stale"
	case errors.Is(err, ade.ErrServerChanged):
		status = 409
		code = "server-change"
	case errors.Is(err, ade.ErrConversionRequired):
		status = 409
		code = "conversion-required"
	case errors.Is(err, ade.ErrOnboardingAcknowledgment), errors.Is(err, ade.ErrAccountHintChanged):
		status = 409
		code = "acknowledgment-required"
	case errors.Is(err, ade.ErrOnboardingRateLimited):
		status = 429
		code = "rate-limited"
	case errors.Is(err, ade.ErrOnboardingProviderUnavailable):
		code = "provider-unavailable"
	}
	w.Header().Set("Cache-Control", "no-store")
	// Shared writeNoStoreJSON adds failure metadata. This frozen ADE surface
	// intentionally returns only its closed error code, without cause details.
	writeJSON(w, status, map[string]string{"error": code})
}
func (r mdmADEOnboardingRoutes) mutation(w http.ResponseWriter, q *http.Request, schema strictObject, idem bool) ([]byte, auth.Session, string, bool) {
	invalid := func() ([]byte, auth.Session, string, bool) {
		adeRouteError(w, ade.ErrOnboardingInvalid)
		return nil, auth.Session{}, "", false
	}
	if q == nil || q.URL.RawQuery != "" || q.URL.ForceQuery || !exactSingletonHeader(q, "Content-Type", "application/json") || !ownerTransportHeader(q, "Origin", r.config.ExpectedOrigin) || !ownerTransportHeader(q, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(q, "Sec-Fetch-Mode", "cors") {
		return invalid()
	}
	key := ""
	if idem {
		var ok bool
		key, ok = exactNonEmptyVisibleHeader(q, "Idempotency-Key")
		if !ok || len(key) < 16 || len(key) > 512 {
			return invalid()
		}
	} else if len(q.Header.Values("Idempotency-Key")) != 0 {
		return invalid()
	}
	if q.Body == nil {
		return invalid()
	}
	raw, err := io.ReadAll(io.LimitReader(q.Body, int64(r.limits.BodyBytes)+1))
	if err != nil || len(raw) > r.limits.BodyBytes {
		clear(raw)
		return invalid()
	}
	if _, err = decodeStrictObject(raw, schema); err != nil {
		clear(raw)
		return invalid()
	}
	owner, ok := r.browser.authorizeRequest(w, q)
	if !ok {
		clear(raw)
		return nil, auth.Session{}, "", false
	}
	return raw, owner, key, true
}
func (r mdmADEOnboardingRoutes) status(w http.ResponseWriter, q *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if q.URL.RawQuery != "" || q.URL.ForceQuery || len(q.Header.Values("Content-Type")) != 0 || len(q.Header.Values("Idempotency-Key")) != 0 || q.ContentLength > 0 || len(q.TransferEncoding) != 0 {
		adeRouteError(w, ade.ErrOnboardingInvalid)
		return
	}
	if q.Body != nil {
		body, err := io.ReadAll(io.LimitReader(q.Body, 1))
		if err != nil || len(body) != 0 {
			adeRouteError(w, ade.ErrOnboardingInvalid)
			return
		}
	}
	owner, ok := r.browser.authorizeRequest(w, q)
	if !ok {
		return
	}
	result, err := r.config.Service.Status(q.Context(), owner)
	if err != nil {
		adeRouteError(w, err)
		return
	}
	writeNoStoreJSON(w, 200, result)
}
func (r mdmADEOnboardingRoutes) start(w http.ResponseWriter, q *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	raw, owner, key, ok := r.mutation(w, q, adeStartSchema, true)
	if !ok {
		return
	}
	defer clear(raw)
	var request ade.OnboardingStartRequest
	if json.Unmarshal(raw, &request) != nil {
		adeRouteError(w, ade.ErrOnboardingInvalid)
		return
	}
	result, err := r.config.Service.Start(q.Context(), owner, request, key)
	if err != nil {
		adeRouteError(w, err)
		return
	}
	writeNoStoreJSON(w, 200, result)
}
func (r mdmADEOnboardingRoutes) recover(w http.ResponseWriter, q *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	raw, owner, _, ok := r.mutation(w, q, emptyObject, false)
	if !ok {
		return
	}
	defer clear(raw)
	result, err := r.config.Service.Recover(q.Context(), owner)
	if err != nil {
		adeRouteError(w, err)
		return
	}
	writeNoStoreJSON(w, 200, result)
}
func (r mdmADEOnboardingRoutes) validate(w http.ResponseWriter, q *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	raw, owner, key, ok := r.mutation(w, q, adeValidateSchema, true)
	if !ok {
		return
	}
	defer clear(raw)
	id := chi.URLParam(q, "id")
	if !canonicalid.Valid(id) {
		adeRouteError(w, ade.ErrOnboardingInvalid)
		return
	}
	var request struct {
		P7M string `json:"p7m"`
	}
	if json.Unmarshal(raw, &request) != nil {
		adeRouteError(w, ade.ErrOnboardingInvalid)
		return
	}
	// Canonical base64 only, with decoded bound enforced before CMS work. Invalid
	// encoding still enters the authorized service attempt counter as empty input.
	var upload []byte
	if len(request.P7M) <= base64.StdEncoding.EncodedLen(r.limits.CMSBytes) {
		decoded, err := base64.StdEncoding.DecodeString(request.P7M)
		if err == nil && base64.StdEncoding.EncodeToString(decoded) == request.P7M {
			upload = decoded
		} else {
			clear(decoded)
		}
	}
	defer clear(upload)
	result, err := r.config.Service.Validate(q.Context(), owner, id, upload, key)
	if err != nil {
		if errors.Is(err, ade.ErrValidationStepUp) && auth.StepUpRequired(q.Context()) {
			// The shared boundary prompts in place before upload admission.
			adeRouteError(w, ade.ErrOnboardingForbidden)
			return
		}
		// Once admitted, all service refusals use the same response envelope.
		adeRouteError(w, ade.ErrOnboardingUploadInvalid)
		return
	}
	writeNoStoreJSON(w, 200, result)
}
func (r mdmADEOnboardingRoutes) activate(w http.ResponseWriter, q *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	raw, owner, key, ok := r.mutation(w, q, adeActivateSchema, true)
	if !ok {
		return
	}
	defer clear(raw)
	id := chi.URLParam(q, "id")
	if !canonicalid.Valid(id) {
		adeRouteError(w, ade.ErrOnboardingInvalid)
		return
	}
	var request ade.OnboardingActivateRequest
	if json.Unmarshal(raw, &request) != nil {
		adeRouteError(w, ade.ErrOnboardingInvalid)
		return
	}
	if err := r.config.Service.Activate(q.Context(), owner, id, request, key); err != nil {
		adeRouteError(w, err)
		return
	}
	w.WriteHeader(204)
}
func (r mdmADEOnboardingRoutes) abandon(w http.ResponseWriter, q *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	raw, owner, key, ok := r.mutation(w, q, adeAbandonSchema, true)
	if !ok {
		return
	}
	defer clear(raw)
	id := chi.URLParam(q, "id")
	if !canonicalid.Valid(id) {
		adeRouteError(w, ade.ErrOnboardingInvalid)
		return
	}
	var request ade.OnboardingAbandonRequest
	if json.Unmarshal(raw, &request) != nil {
		adeRouteError(w, ade.ErrOnboardingInvalid)
		return
	}
	if err := r.config.Service.Abandon(q.Context(), owner, id, request, key); err != nil {
		adeRouteError(w, err)
		return
	}
	w.WriteHeader(204)
}
