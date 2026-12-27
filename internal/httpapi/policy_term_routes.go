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

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/conformance"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/packagetaxonomy"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policyterm"
	"github.com/m7kni/brewmdm-control-plane/internal/versionceiling"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/m7kni/brewmdm-protocol/go/licenceevidence"
	"github.com/m7kni/brewmdm-protocol/go/packageversion"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type PolicyTermEvidenceReporter interface {
	Report(context.Context, string, []byte) (policyterm.EvidenceReceipt, error)
}

type PolicyTermConformanceReader interface {
	List(context.Context, auth.Session) (conformance.Page, error)
}

type PolicyTermRemediator interface {
	RemediateForbidden(context.Context, auth.Session, OwnerOperationCreate) (OwnerOperationDetail, error)
}

type VersionCeilingReader interface {
	List(context.Context, auth.Session) (versionceiling.Page, error)
}

type VersionCeilingAuthor interface {
	VersionCeilingAuthoring(context.Context, auth.Session, uint64, []protocol.VersionCeilingV1) (policy.AuthoringInput, error)
}

type PackageTaxonomyPolicyExpander interface {
	ExpandPolicyTerms(context.Context, packagetaxonomy.PolicyTerms, packagetaxonomy.CategoryPolicyTerms) (packagetaxonomy.PolicyTerms, error)
}

type PolicyTermRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	AgentAuthority AgentSessionAuthorizer
	Evidence       PolicyTermEvidenceReporter
	Activation     OwnerPolicyActivation
	Conformance    PolicyTermConformanceReader
	Remediation    PolicyTermRemediator
	Taxonomy       PackageTaxonomyPolicyExpander
	// Ceilings reads version ceilings and what inventory says about them.
	Ceilings VersionCeilingReader
	// CeilingAuthoring republishes a fleet baseline with another ceiling set.
	CeilingAuthoring VersionCeilingAuthor
	ExpectedOrigin   string
	ResponseBytes    uint64
}

func MountPolicyTermRoutes(router chi.Router, config *PolicyTermRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Sessions == nil || config.AgentAuthority == nil || config.Evidence == nil || config.Activation == nil || config.Conformance == nil || config.Remediation == nil || config.Ceilings == nil || config.CeilingAuthoring == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.ResponseBytes == 0 || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete policy-term route dependencies are required")
	}
	routes := policyTermRoutes{config: *config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Post("/api/v1/agent/install-candidate-licence-evidence", routes.reportEvidence)
	router.Method(http.MethodPost, "/api/v1/policy/terms/activate", agentOperation{authz.PolicyActivate, routes.activate})
	router.Method(http.MethodGet, "/api/v1/policy/version-ceilings", agentOperation{authz.ConformanceRead, routes.listVersionCeilings})
	router.Method(http.MethodPost, "/api/v1/policy/version-ceilings/activate", agentOperation{authz.PolicyActivate, routes.activateVersionCeilings})
	router.Method(http.MethodGet, "/api/v1/conformance", agentOperation{authz.ConformanceRead, routes.listConformance})
	router.Method(http.MethodPost, "/api/v1/conformance/remediate", agentOperation{authz.OperationsCreate, routes.remediate})
	return nil
}

type policyTermRoutes struct {
	config  PolicyTermRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes policyTermRoutes) reportEvidence(writer http.ResponseWriter, request *http.Request) {
	if request.Body == nil || !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		agentSchemaFailure(writer)
		return
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	deviceID, err := routes.config.AgentAuthority.Authorize(request.Context(), endpoint.SessionTokenDigest(digest))
	if errors.Is(err, ErrAgentSessionUnauthorized) {
		agentAuthenticationFailure(writer)
		return
	}
	if err != nil || !canonicalid.Valid(deviceID) {
		writeFailure(writer, FailureSet{Dependency: ErrAgentSessionUnavailable})
		return
	}
	maximum := int64(licenceevidence.InstallCandidateLicenceV1OuterIngressBytes)
	raw, err := io.ReadAll(io.LimitReader(request.Body, maximum+1))
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: policyterm.ErrUnavailable})
		return
	}
	if int64(len(raw)) > maximum {
		writeNoStoreJSON(writer, http.StatusRequestEntityTooLarge, map[string]string{"error": "request-too-large"})
		return
	}
	receipt, err := routes.config.Evidence.Report(request.Context(), deviceID, raw)
	if err != nil {
		switch {
		case errors.Is(err, policyterm.ErrInvalidInput):
			agentSchemaFailure(writer)
		case errors.Is(err, policyterm.ErrUnauthorized):
			agentAuthenticationFailure(writer)
		case errors.Is(err, policyterm.ErrConflict):
			writeFailure(writer, FailureSet{State: err})
		default:
			writeFailure(writer, FailureSet{Dependency: err})
		}
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, receipt)
}

type policyTermsActivationBody struct {
	ExpectedRevision  uint64                                             `json:"expectedRevision"`
	Formulae          protocol.EffectivePolicySectionV2                  `json:"formulae"`
	Casks             protocol.EffectivePolicySectionV2                  `json:"casks"`
	ForbiddenLicences []string                                           `json:"forbiddenLicences"`
	ForbiddenPackages []protocol.EffectivePolicyBundleV2PackageReference `json:"forbiddenPackages"`
	AllowedTaps       []string                                           `json:"allowedTaps"`
	TapTrustTerms     []protocol.TapTrustPairV1                          `json:"tapTrustTerms,omitempty"`
	Categories        *PackageTaxonomyPolicyTermsV1                      `json:"categories,omitempty"`
}

var policyTermsActivationSchema = func() strictObject {
	section := strictObject{fields: map[string]strictRule{
		"admission": {kind: strictString}, "allowed": {kind: strictStringArray},
		"required": {kind: strictStringArray}, "prohibited": {kind: strictStringArray},
	}, required: required("admission", "allowed", "required", "prohibited")}
	categorySection := strictObject{fields: map[string]strictRule{
		"allowed": {kind: strictStringArray}, "required": {kind: strictStringArray}, "prohibited": {kind: strictStringArray},
	}}
	categories := strictObject{fields: map[string]strictRule{
		"formulae": {kind: strictObjectKind, object: categorySection}, "casks": {kind: strictObjectKind, object: categorySection},
	}}
	packageRef := strictObject{fields: map[string]strictRule{
		"kind": {kind: strictString}, "identity": {kind: strictString},
	}, required: required("kind", "identity")}
	return strictObject{fields: map[string]strictRule{
		"expectedRevision": {kind: strictNumber},
		"formulae":         {kind: strictObjectKind, object: section}, "casks": {kind: strictObjectKind, object: section},
		"forbiddenLicences": {kind: strictStringArray}, "forbiddenPackages": {kind: strictObjectArray, object: packageRef},
		"tapTrustTerms": {kind: strictObjectArray, object: strictObject{
			fields: map[string]strictRule{"identity": {kind: strictString}, "remote": {kind: strictString}}, required: required("identity", "remote"),
		}},
		"allowedTaps": {kind: strictStringArray}, "categories": {kind: strictNullableObjectKind, object: categories},
	}, required: required("expectedRevision", "formulae", "casks", "forbiddenLicences", "forbiddenPackages", "allowedTaps")}
}()

type policyUpgradeSafetyActivationBody struct {
	ExpectedRevision uint64                     `json:"expectedRevision"`
	UpgradeSafety    policy.UpgradeSafetyIntent `json:"upgradeSafety"`
}

var policyUpgradeSafetyActivationSchema = func() strictObject {
	packageRef := strictObject{fields: map[string]strictRule{
		"kind": {kind: strictString}, "identity": {kind: strictString},
	}, required: required("kind", "identity")}
	blocker := strictObject{fields: map[string]strictRule{
		"kind": {kind: strictString}, "value": {kind: strictString},
	}, required: required("kind", "value")}
	quietHours := strictObject{fields: map[string]strictRule{
		"startMinute": {kind: strictNumber}, "endMinute": {kind: strictNumber}, "timeZone": {kind: strictString},
	}, required: required("startMinute", "endMinute", "timeZone")}
	rule := strictObject{fields: map[string]strictRule{
		"package": {kind: strictObjectKind, object: packageRef}, "targetVersion": {kind: strictString},
		"blockingBehavior": {kind: strictString}, "blockingProcesses": {kind: strictObjectArray, object: blocker},
		"deadlineOffsetSeconds": {kind: strictNullableNumber},
	}, required: required("package", "targetVersion", "blockingBehavior", "blockingProcesses", "deadlineOffsetSeconds")}
	intent := strictObject{fields: map[string]strictRule{
		"quietHours": {kind: strictObjectKind, object: quietHours}, "packages": {kind: strictObjectArray, object: rule},
	}, required: required("quietHours", "packages")}
	return strictObject{fields: map[string]strictRule{
		"expectedRevision": {kind: strictNumber}, "upgradeSafety": {kind: strictObjectKind, object: intent},
	}, required: required("expectedRevision", "upgradeSafety")}
}()

func (routes policyTermRoutes) activate(writer http.ResponseWriter, request *http.Request) {
	if !routes.browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") || request.Body == nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	key, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !ok || !validAgentIdempotencyKey(key) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	maximum := int64(browserauth.BrowserAuthOuterIngressBytes)
	raw, err := io.ReadAll(io.LimitReader(request.Body, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, err := decodeStrictObject(raw, policyUpgradeSafetyActivationSchema); err == nil {
		var body policyUpgradeSafetyActivationBody
		if json.Unmarshal(raw, &body) != nil {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		if session.AgentGrant != nil {
			writeActivationFailure(writer, policy.ErrActivationForbidden)
			return
		}
		routes.activateTermsInput(writer, request, session, key, raw, body.ExpectedRevision, policy.NewUpgradeSafetyAuthoring(body.UpgradeSafety))
		return
	}
	var body policyTermsActivationBody
	if _, err := decodeStrictObject(raw, policyTermsActivationSchema); err != nil || json.Unmarshal(raw, &body) != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if body.Categories != nil {
		if routes.config.Taxonomy == nil {
			writeFailure(writer, FailureSet{Dependency: packagetaxonomy.ErrUnavailable})
			return
		}
		expanded, expansionErr := routes.config.Taxonomy.ExpandPolicyTerms(request.Context(), packagetaxonomy.PolicyTerms{
			Formulae: packagetaxonomy.PolicyTermSection{Allowed: body.Formulae.Allowed, Required: body.Formulae.Required, Prohibited: body.Formulae.Prohibited},
			Casks:    packagetaxonomy.PolicyTermSection{Allowed: body.Casks.Allowed, Required: body.Casks.Required, Prohibited: body.Casks.Prohibited},
		}, body.Categories.Domain())
		if expansionErr != nil {
			if errors.Is(expansionErr, packagetaxonomy.ErrInvalidInput) {
				writeFailure(writer, FailureSet{Schema: expansionErr})
			} else {
				writeFailure(writer, FailureSet{Dependency: expansionErr})
			}
			return
		}
		body.Formulae.Allowed, body.Formulae.Required, body.Formulae.Prohibited = expanded.Formulae.Allowed, expanded.Formulae.Required, expanded.Formulae.Prohibited
		body.Casks.Allowed, body.Casks.Required, body.Casks.Prohibited = expanded.Casks.Allowed, expanded.Casks.Required, expanded.Casks.Prohibited
	}
	input, err := policy.NewAuthoringInputWithTerms(body.Formulae, body.Casks, &body.ForbiddenLicences, &body.ForbiddenPackages, &body.AllowedTaps)
	if err == nil && body.TapTrustTerms != nil {
		input, err = input.WithTapTrustTerms(body.TapTrustTerms)
	}
	if err != nil {
		writeFailure(writer, FailureSet{Schema: err})
		return
	}
	routes.activateTermsInput(writer, request, session, key, raw, body.ExpectedRevision, input)
}

func (routes policyTermRoutes) activateTermsInput(writer http.ResponseWriter, request *http.Request, session auth.Session, key string, raw []byte, expectedRevision uint64, input policy.AuthoringInput) {
	idempotencyDigest := sha256.Sum256([]byte("brewmdm.policy-activation.idempotency/v1\x00" + key))
	requestFingerprint := sha256.Sum256(append([]byte("brewmdm.policy-activation.request/v1\x00"), raw...))
	activation, err := newPolicyActivationRequest(session, expectedRevision, endpoint.IdempotencyDigest(idempotencyDigest[:]), endpoint.RequestFingerprint(requestFingerprint[:]), input)
	if err != nil {
		writeFailure(writer, FailureSet{Schema: err})
		return
	}
	routes.writeActivation(writer, request, activation)
}

func (routes policyTermRoutes) writeActivation(writer http.ResponseWriter, request *http.Request, activation policy.ActivationRequest) {
	receipt, err := routes.config.Activation.Activate(request.Context(), activation)
	if err != nil {
		writeActivationFailure(writer, err)
		return
	}
	if (receipt.Status != policy.ActivationStatusActivated && receipt.Status != policy.ActivationStatusReplayed) || !canonicalid.Valid(receipt.PolicyID) || receipt.Revision == 0 || receipt.ActivatedAt.IsZero() || !canonicalid.Valid(receipt.ActivatedByOwnerUserID) {
		writeFailure(writer, FailureSet{Dependency: policy.ErrPolicyUnavailable})
		return
	}
	routes.write(writer, http.StatusOK, map[string]any{"status": receipt.Status, "receipt": map[string]any{
		"policyId": receipt.PolicyID, "revision": receipt.Revision, "activatedAt": receipt.ActivatedAt.UTC(), "activatedByOwnerUserId": receipt.ActivatedByOwnerUserID,
	}})
}

type versionCeilingsActivationBody struct {
	ExpectedRevision *uint64                     `json:"expectedRevision"`
	VersionCeilings  []protocol.VersionCeilingV1 `json:"versionCeilings"`
}

// versionCeilingsBodyBytes admits every set the protocol can sign: the ordinary
// browser bound plus the largest identity and version of each ceiling, all of
// them plain ASCII, and the JSON around them.
func versionCeilingsBodyBytes() (uint64, error) {
	framing, err := json.Marshal(protocol.VersionCeilingV1{Package: protocol.EffectivePolicyBundleV2PackageReference{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKindFormula}})
	if err != nil {
		return 0, err
	}
	entry := uint64(len(framing)) + 1 + protocol.OperationCommandPackageIdentityUtf8Bytes + packageversion.ComparisonTextUtf8BytesV1
	return browserauth.BrowserAuthOuterIngressBytes + packageversion.VersionCeilingsEntriesV1*entry, nil
}

// activateVersionCeilings replaces the fleet ceiling set and signs a new
// baseline that is otherwise the one at expectedRevision. An empty set removes
// every ceiling.
func (routes policyTermRoutes) activateVersionCeilings(writer http.ResponseWriter, request *http.Request) {
	if !routes.browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") || request.Body == nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	key, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !ok || !validAgentIdempotencyKey(key) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	maximum, err := versionCeilingsBodyBytes()
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, int64(maximum))) // #nosec G115 -- a sum of protocol limits, far below MaxInt64.
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body versionCeilingsActivationBody
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || body.ExpectedRevision == nil || body.VersionCeilings == nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	input, err := routes.config.CeilingAuthoring.VersionCeilingAuthoring(request.Context(), session, *body.ExpectedRevision, body.VersionCeilings)
	if errors.Is(err, policy.ErrActivationInvalid) {
		writeFailure(writer, FailureSet{Schema: err, Parameter: "versionCeilings"})
		return
	}
	if err != nil {
		writeActivationFailure(writer, err)
		return
	}
	idempotencyDigest := sha256.Sum256([]byte("brewmdm.policy-activation.idempotency/v1\x00" + key))
	requestFingerprint := sha256.Sum256(append([]byte("brewmdm.policy-activation.version-ceilings/v1\x00"), raw...))
	activation, err := newPolicyActivationRequest(session, *body.ExpectedRevision, endpoint.IdempotencyDigest(idempotencyDigest[:]), endpoint.RequestFingerprint(requestFingerprint[:]), input)
	if err != nil {
		writeFailure(writer, FailureSet{Schema: err})
		return
	}
	routes.writeActivation(writer, request, activation)
}

func (routes policyTermRoutes) listVersionCeilings(writer http.ResponseWriter, request *http.Request) {
	if len(request.URL.Query()) != 0 || !routes.validGET(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	page, err := routes.config.Ceilings.List(request.Context(), session)
	if err != nil {
		if errors.Is(err, versionceiling.ErrForbidden) {
			writeFailure(writer, FailureSet{Authorization: err})
		} else {
			writeFailure(writer, FailureSet{Dependency: err})
		}
		return
	}
	routes.write(writer, http.StatusOK, page)
}

func (routes policyTermRoutes) listConformance(writer http.ResponseWriter, request *http.Request) {
	if len(request.URL.Query()) != 0 || !routes.validGET(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	page, err := routes.config.Conformance.List(request.Context(), session)
	if err != nil {
		if errors.Is(err, conformance.ErrForbidden) {
			writeFailure(writer, FailureSet{Authorization: err})
		} else {
			writeFailure(writer, FailureSet{Dependency: err})
		}
		return
	}
	routes.write(writer, http.StatusOK, page)
}

var remediationSchema = strictObject{fields: map[string]strictRule{
	"kind": {kind: strictString}, "identity": {kind: strictString}, "endpointIds": {kind: strictStringArray},
}, required: required("kind", "identity", "endpointIds")}

func (routes policyTermRoutes) remediate(writer http.ResponseWriter, request *http.Request) {
	if !routes.browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") || request.Body == nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	key, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !ok || !validAgentIdempotencyKey(key) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(browserauth.BrowserAuthOuterIngressBytes)+1))
	if err != nil || uint64(len(raw)) > browserauth.BrowserAuthOuterIngressBytes {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	fields, err := decodeStrictObject(raw, remediationSchema)
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var kind, identity string
	var endpointIDs []string
	if json.Unmarshal(fields["kind"], &kind) != nil || json.Unmarshal(fields["identity"], &identity) != nil || json.Unmarshal(fields["endpointIds"], &endpointIDs) != nil || len(endpointIDs) == 0 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	target := OwnerOperationPackage{Kind: kind, Identity: identity}
	idempotency, fingerprint := ownerOperationDigests("create", key, "homebrew-uninstall", target, nil, endpointIDs, nil, "")
	detail, err := routes.config.Remediation.RemediateForbidden(request.Context(), session, OwnerOperationCreate{Command: "homebrew-uninstall", Target: target, TargetEndpointIDs: endpointIDs, IdempotencyDigest: idempotency, RequestFingerprint: fingerprint})
	if err != nil {
		writeOwnerOperationFailure(writer, err)
		return
	}
	routes.write(writer, http.StatusCreated, map[string]any{"operation": detail})
}

func (routes policyTermRoutes) validGET(request *http.Request) bool {
	if !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		return false
	}
	origins := request.Header.Values("Origin")
	return len(origins) <= 1 && (len(origins) == 0 || origins[0] == routes.config.ExpectedOrigin)
}

func (routes policyTermRoutes) write(writer http.ResponseWriter, status int, value any) {
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(value) != nil || int64(output.Len()) > int64(routes.config.ResponseBytes) { // #nosec G115 -- route construction bounds ResponseBytes below MaxInt64.
		writeFailure(writer, FailureSet{Dependency: policyterm.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write(output.Bytes())
}
