package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"

	"github.com/go-chi/chi/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
)

// ServiceCertificateTemplateParameter is the failure parameter of a delivery
// refused because the device does not report a value the configuration's
// templates name (its serial number or hardware UDID).
const ServiceCertificateTemplateParameter = "deviceTemplateValues"

// ServiceCertificateUserChannelParameter is the failure parameter of a
// user-channel delivery to a Mac device enrolment with no current user channel.
const ServiceCertificateUserChannelParameter = "userChannel"

// ServiceCertificateUserChannelEnrolmentParameter is the failure parameter of
// a user-channel delivery to a Mac with several user channels: the request
// must name the user-channel enrolment.
const ServiceCertificateUserChannelEnrolmentParameter = "userChannelEnrolment"

// ServiceCertificatesFormat names the owner list document.
const ServiceCertificatesFormat = "brewmdm.mdm-service-certificates.v1"

// OwnerServiceCertificateService is the owner surface of external SCEP
// service certificates. No method returns the CA challenge.
type OwnerServiceCertificateService interface {
	List(context.Context, auth.Session) ([]servicecert.Summary, error)
	Save(context.Context, auth.Session, string, servicecert.Input) (servicecert.Summary, error)
	Deliver(context.Context, auth.Session, string, string, bool) (servicecert.Delivery, error)
	Revoke(context.Context, auth.Session, string, string) (servicecert.Delivery, error)
}

// OwnerServiceCertificateRoutesConfig is the seam production composition fills.
type OwnerServiceCertificateRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        OwnerServiceCertificateService
	ExpectedOrigin string
	// Limits is api/service-certificate-limits.v1.json; requestBytes caps
	// every request body.
	Limits adminapi.ServiceCertificateLimits
	// BuiltInCA, when set, mounts the built-in service CA set-up (#2948).
	BuiltInCA OwnerServiceCAService
}

// OwnerServiceCAService is the owner surface of the built-in service CA. No
// method takes or returns a private key: the issuing key is generated and
// sealed by the instance, and the root key never reaches it.
type OwnerServiceCAService interface {
	Status(context.Context, auth.Session) (servicecert.CAStatus, error)
	BeginIssuingCA(context.Context, auth.Session) (servicecert.CAStatus, error)
	ActivateIssuingCA(context.Context, auth.Session, []byte, []byte) (servicecert.CAStatus, error)
}

type ownerServiceCertificateRoutes struct {
	browser      ownerEnrollmentRoutes
	service      OwnerServiceCertificateService
	builtIn      OwnerServiceCAService
	limits       adminapi.ServiceCertificateLimits
	requestBytes int64
}

// MountOwnerServiceCertificateRoutes mounts the list read, the write-only
// configuration save, the delivery request and the revocation record.
func MountOwnerServiceCertificateRoutes(router chi.Router, config OwnerServiceCertificateRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) ||
		config.Limits.RequestBytes == 0 || config.Limits.RequestBytes >= math.MaxInt32 || config.Limits.SlugBytes == 0 {
		return errors.New("owner service certificate route dependencies are required")
	}
	routes := ownerServiceCertificateRoutes{
		browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}, service: config.Service,
		builtIn: config.BuiltInCA, limits: config.Limits, requestBytes: int64(config.Limits.RequestBytes), // #nosec G115 -- checked below MaxInt32 above.
	}
	router.Method(http.MethodGet, "/api/v1/mdm/service-certificates", agentOperation{authz.EndpointSecretsManage, routes.list})
	router.Method(http.MethodPut, "/api/v1/mdm/service-certificates/{slug}", agentOperation{authz.EndpointSecretsManage, routes.save})
	router.Method(http.MethodPost, "/api/v1/mdm/service-certificates/{slug}/deliveries", agentOperation{authz.OperationsCreate, routes.deliver})
	router.Method(http.MethodPost, "/api/v1/mdm/service-certificates/{slug}/revocations", agentOperation{authz.OperationsCreate, routes.revoke})
	if config.BuiltInCA != nil {
		router.Method(http.MethodGet, "/api/v1/mdm/service-ca", agentOperation{authz.EndpointSecretsManage, routes.caStatus})
		router.Method(http.MethodPost, "/api/v1/mdm/service-ca/issuing-requests", agentOperation{authz.EndpointSecretsManage, routes.caBegin})
		router.Method(http.MethodPut, "/api/v1/mdm/service-ca/issuing-certificate", agentOperation{authz.EndpointSecretsManage, routes.caActivate})
	}
	return nil
}

// caStatus reads the built-in CA: the pending CSR and the active chain.
func (x ownerServiceCertificateRoutes) caStatus(w http.ResponseWriter, r *http.Request) {
	if !(mdmLayerRoutes{}).readRequest(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	status, err := x.builtIn.Status(r.Context(), session)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, status)
}

// caBegin generates and seals a new issuing key and returns its CSR. The body
// is an empty JSON object: the instance chooses the key.
func (x ownerServiceCertificateRoutes) caBegin(w http.ResponseWriter, r *http.Request) {
	if !x.validMutation(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, ok := x.readBody(w, r)
	if !ok || !strictBaselineObject(raw, nil, nil) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	status, err := x.builtIn.BeginIssuingCA(r.Context(), session)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusCreated, status)
}

// caActivate installs the issuing certificate the Owner's offline root signed
// for the pending key, with that root. Both are PEM strings: public material.
func (x ownerServiceCertificateRoutes) caActivate(w http.ResponseWriter, r *http.Request) {
	if !x.validMutation(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, ok := x.readBody(w, r)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body struct {
		IssuerCertificate string `json:"issuerCertificate"`
		RootCertificate   string `json:"rootCertificate"`
	}
	if !baselineJSONHasNoNull(raw) || !strictBaselineObject(raw, []string{"issuerCertificate", "rootCertificate"}, nil) || !decodeBaselineStrings(raw, &body) ||
		body.IssuerCertificate == "" || body.RootCertificate == "" {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	status, err := x.builtIn.ActivateIssuingCA(r.Context(), session, []byte(body.IssuerCertificate), []byte(body.RootCertificate))
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, status)
}

func (x ownerServiceCertificateRoutes) list(w http.ResponseWriter, r *http.Request) {
	if !(mdmLayerRoutes{}).readRequest(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	summaries, err := x.service.List(r.Context(), session)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		Format         string                `json:"format"`
		Configurations []servicecert.Summary `json:"configurations"`
	}{ServiceCertificatesFormat, summaries})
}

// validMutation is the owner update header contract: a JSON body from the
// expected origin, no query, no content encoding, no Authorization header and
// no Idempotency-Key. The CSRF header and cookie are checked by
// authorizeRequest.
func (x ownerServiceCertificateRoutes) validMutation(request *http.Request) bool {
	return request != nil && request.Body != nil && request.URL.RawQuery == "" && !request.URL.ForceQuery && x.browser.validSchemaRequest(request) &&
		!headerPresent(request, "Content-Encoding") && !headerPresent(request, "Authorization") && !headerPresent(request, "Idempotency-Key")
}

func (x ownerServiceCertificateRoutes) readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, x.requestBytes))
	if err != nil {
		clear(raw)
		return nil, false
	}
	return raw, true
}

// save stores a new revision. The challenge is read once into the request
// and handed to the service, which seals it; no response, error or log line
// carries it, and the response is the value-free summary.
func (x ownerServiceCertificateRoutes) save(w http.ResponseWriter, r *http.Request) {
	slug := chi.URLParam(r, "slug")
	if !x.validMutation(r) || !servicecert.ValidSlug(slug, x.limits) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, ok := x.readBody(w, r)
	defer clear(raw)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	input, ok := decodeServiceCertificateInput(raw)
	defer clear(input.Challenge)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	summary, err := x.service.Save(r.Context(), session, slug, input)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, summary)
}

func (x ownerServiceCertificateRoutes) deliver(w http.ResponseWriter, r *http.Request) {
	slug := chi.URLParam(r, "slug")
	if !x.validMutation(r) || !servicecert.ValidSlug(slug, x.limits) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, ok := x.readBody(w, r)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	// recoveryBoundaryAcknowledged is required and explicit: a client never
	// omits it, so a missing acknowledgement is never a silent false.
	var body struct {
		EnrolmentID                  string `json:"enrolmentId"`
		RecoveryBoundaryAcknowledged bool   `json:"recoveryBoundaryAcknowledged"`
	}
	if !baselineJSONHasNoNull(raw) || !strictBaselineObject(raw, []string{"enrolmentId", "recoveryBoundaryAcknowledged"}, nil) || !decodeBaselineStrings(raw, &body) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	delivery, err := x.service.Deliver(r.Context(), session, slug, body.EnrolmentID, body.RecoveryBoundaryAcknowledged)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusAccepted, delivery)
}

// revoke records that the CA revoked one enrolment's installed certificate.
func (x ownerServiceCertificateRoutes) revoke(w http.ResponseWriter, r *http.Request) {
	slug := chi.URLParam(r, "slug")
	if !x.validMutation(r) || !servicecert.ValidSlug(slug, x.limits) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, ok := x.readBody(w, r)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body struct {
		EnrolmentID string `json:"enrolmentId"`
	}
	if !baselineJSONHasNoNull(raw) || !strictBaselineObject(raw, []string{"enrolmentId"}, nil) || !decodeBaselineStrings(raw, &body) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	delivery, err := x.service.Revoke(r.Context(), session, slug, body.EnrolmentID)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, delivery)
}

var (
	serviceCertificateRequired = []string{"displayName", "issuerOwner", "caUrl", "subject", "subjectAltName", "keySize", "keyUsage", "validityDays", "renewalWindowDays", "soleManagementRoute", "recoveryBoundaryAcknowledged"}
	serviceCertificateOptional = []string{"builtIn", "challenge", "trustAnchors", "wifi", "vpn", "channel", "issuer", "acme", "groupIds"}
	serviceCertificateAltKeys  = []string{"dnsName", "rfc822Name", "uniformResourceIdentifier", "ntPrincipalName"}
)

// decodeServiceCertificateInput reads one save body with exact keys at every
// level and no nulls. The challenge, when present, must be a JSON string.
func decodeServiceCertificateInput(raw []byte) (servicecert.Input, bool) {
	var nested map[string]json.RawMessage
	if !baselineJSONHasNoNull(raw) || !strictBaselineObject(raw, serviceCertificateRequired, serviceCertificateOptional) || json.Unmarshal(raw, &nested) != nil {
		return servicecert.Input{}, false
	}
	if !strictBaselineObject(nested["subjectAltName"], nil, serviceCertificateAltKeys) || !baselineJSONArray(raw, "subject") {
		return servicecert.Input{}, false
	}
	var subject []json.RawMessage
	if json.Unmarshal(nested["subject"], &subject) != nil {
		return servicecert.Input{}, false
	}
	for _, item := range subject {
		if !strictBaselineObject(item, []string{"type", "value"}, nil) {
			return servicecert.Input{}, false
		}
	}
	for _, key := range []string{"trustAnchors", "groupIds"} {
		if values, present := nested[key]; present && !jsonStringArray(values) {
			return servicecert.Input{}, false
		}
	}
	if wifi, present := nested["wifi"]; present {
		if !strictBaselineObject(wifi, []string{"ssid", "hidden", "autoJoin"}, []string{"trustedServerNames"}) {
			return servicecert.Input{}, false
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(wifi, &fields) != nil {
			return servicecert.Input{}, false
		}
		if names, present := fields["trustedServerNames"]; present && !jsonStringArray(names) {
			return servicecert.Input{}, false
		}
	}
	if vpn, present := nested["vpn"]; present && !strictBaselineObject(vpn, []string{"name", "remoteAddress", "remoteIdentifier", "localIdentifier"}, nil) {
		return servicecert.Input{}, false
	}
	if acme, present := nested["acme"]; present {
		if !strictBaselineObject(acme, []string{"keyType", "hardwareBound", "attest"}, []string{"extendedKeyUsage"}) {
			return servicecert.Input{}, false
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(acme, &fields) != nil {
			return servicecert.Input{}, false
		}
		if usages, present := fields["extendedKeyUsage"]; present && !jsonStringArray(usages) {
			return servicecert.Input{}, false
		}
	}
	var challenge string
	if value, present := nested["challenge"]; present {
		if len(bytes.TrimSpace(value)) == 0 || bytes.TrimSpace(value)[0] != '"' || json.Unmarshal(value, &challenge) != nil || challenge == "" {
			return servicecert.Input{}, false
		}
	}
	var body struct {
		servicecert.Settings
		Challenge                    *string  `json:"challenge"`
		RecoveryBoundaryAcknowledged bool     `json:"recoveryBoundaryAcknowledged"`
		GroupIDs                     []string `json:"groupIds"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil {
		return servicecert.Input{}, false
	}
	input := servicecert.Input{Settings: body.Settings, RecoveryBoundaryAcknowledged: body.RecoveryBoundaryAcknowledged, GroupIDs: body.GroupIDs}
	if challenge != "" {
		input.Challenge = []byte(challenge)
	}
	return input, true
}

// jsonStringArray reports whether raw is a JSON array whose every item is a
// non-empty string (a base64 certificate or a server name).
func jsonStringArray(raw json.RawMessage) bool {
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil || items == nil {
		return false
	}
	for _, item := range items {
		var value string
		trimmed := bytes.TrimSpace(item)
		if len(trimmed) == 0 || trimmed[0] != '"' || json.Unmarshal(trimmed, &value) != nil || value == "" {
			return false
		}
	}
	return true
}

// failure maps a service error to the public vocabulary. Nothing of the
// request is echoed.
func (x ownerServiceCertificateRoutes) failure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, servicecert.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.Is(err, servicecert.ErrNotFound):
		writeFailure(w, FailureSet{Resource: err})
	case errors.Is(err, servicecert.ErrAcknowledgementRequired):
		writeFailure(w, FailureSet{Schema: errInvalidRequest, Parameter: "recoveryBoundaryAcknowledged"})
	case errors.Is(err, servicecert.ErrTemplateUnresolved):
		// Named, never valued: the device does not report a value a template
		// of the configuration names.
		writeFailure(w, FailureSet{Schema: errInvalidRequest, Parameter: ServiceCertificateTemplateParameter})
	case errors.Is(err, servicecert.ErrNoUserChannel):
		writeFailure(w, FailureSet{Schema: errInvalidRequest, Parameter: ServiceCertificateUserChannelParameter})
	case errors.Is(err, servicecert.ErrUserChannelAmbiguous):
		writeFailure(w, FailureSet{Schema: errInvalidRequest, Parameter: ServiceCertificateUserChannelEnrolmentParameter})
	case errors.Is(err, servicecert.ErrInvalid):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, servicecert.ErrConflict), errors.Is(err, servicecert.ErrTarget), errors.Is(err, servicecert.ErrLimit), errors.Is(err, servicecert.ErrNotInstalled):
		writeFailure(w, FailureSet{State: err})
	default:
		writeFailure(w, FailureSet{Dependency: servicecert.ErrUnavailable})
	}
}
