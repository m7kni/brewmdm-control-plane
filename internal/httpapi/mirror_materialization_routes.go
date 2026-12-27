package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrormaterialization"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const mirrorMaterializationIngressBytes = 8192

type MirrorMaterializationService interface {
	IssueMaterialiserCredential(context.Context, auth.Session) (mirrormaterialization.MaterialiserCredential, error)
	RevokeMaterialiserCredential(context.Context, auth.Session, string) error
	CreateMaterialisationJob(context.Context, auth.Session, mirrormaterialization.MaterialisationJobInput) (mirrormaterialization.MaterialisationJob, error)
	ClaimMaterialisationJob(context.Context, []byte) (mirrormaterialization.MaterialisationJobClaim, error)
	RecordMaterialisation(context.Context, []byte, mirrormaterialization.MaterialisationReceipt) error
	ReadMirrorPins(context.Context, []byte, string) (mirrormaterialization.MirrorPins, error)
	AdmitArtifactOperation(context.Context, []byte, mirrormaterialization.AdmissionRequest) error
	GrantArtifactOperation(context.Context, []byte, mirrormaterialization.AdmissionRequest) ([]byte, error)
	OfferArtifactOperation(context.Context, []byte, mirrormaterialization.OfferRequest) (mirrormaterialization.AdmissionRequest, string, error)
}

type MirrorMaterializationRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Authority      AgentSessionAuthorizer
	Service        MirrorMaterializationService
	ExpectedOrigin string
}

func MountMirrorMaterializationRoutes(router chi.Router, config MirrorMaterializationRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Authority == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("mirror materialisation route dependencies are required")
	}
	routes := mirrorMaterializationRoutes{
		browser:   ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin},
		authority: config.Authority,
		service:   config.Service,
	}
	router.Post("/api/v1/homebrew-mirror-materialiser-credentials", routes.issueCredential)
	router.Post("/api/v1/homebrew-mirror-materialiser-credentials/{credentialId}/revoke", routes.revokeCredential)
	router.Method(http.MethodPost, "/api/v1/homebrew-mirror-materialisation-jobs", agentOperation{authz.PolicyActivate, routes.createJob})
	router.Post("/api/v1/homebrew-mirror-materialisation-jobs/claim", routes.claimJob)
	router.Post("/api/v1/homebrew-mirror-materialisations", routes.record)
	router.Post(mirrormaterialization.MirrorPinsPath, routes.readPins)
	router.Post("/agent/v1/homebrew-mirror-artefact-offers", routes.offer)
	router.Post("/agent/v1/homebrew-mirror-artefact-admissions", routes.admit)
	router.Post("/agent/v1/homebrew-mirror-artefact-admission-grants", routes.grant)
	return nil
}

type mirrorMaterializationRoutes struct {
	browser   ownerEnrollmentRoutes
	authority AgentSessionAuthorizer
	service   MirrorMaterializationService
}

type mirrorMaterialiserCredentialRequest struct{}

type mirrorMaterialisationJobRequest struct {
	AssignmentID          string `json:"assignmentId"`
	AssignmentRevision    uint64 `json:"assignmentRevision"`
	AssignmentDigest      string `json:"assignmentDigest"`
	MaterialisationPlanID string `json:"materialisationPlanId"`
	MaterialisationDigest string `json:"materialisationPlanDigest"`
	FormulaName           string `json:"formulaName"`
	BottleTag             string `json:"bottleTag"`
	UpstreamURL           string `json:"upstreamUrl"`
	ArtefactSHA256        string `json:"artefactSha256"`
	MirrorURL             string `json:"mirrorUrl"`
}

type mirrorMaterializationRecordRequest struct {
	MaterialisationRecordID  string `json:"materialisationRecordId"`
	ReceiptID                string `json:"receiptId"`
	MaterialisationJobID     string `json:"materialisationJobId"`
	MaterialisationJobDigest string `json:"materialisationJobDigest"`
	ClaimLeaseID             string `json:"claimLeaseId"`
	ClaimLeaseGeneration     uint64 `json:"claimLeaseGeneration"`
	MaterialisationPlanID    string `json:"materialisationPlanId"`
	MaterialisationDigest    string `json:"materialisationPlanDigest"`
	FormulaName              string `json:"formulaName"`
	BottleTag                string `json:"bottleTag"`
	ArtefactSHA256           string `json:"artefactSha256"`
	MirrorURL                string `json:"mirrorUrl"`
	UpstreamURL              string `json:"upstreamUrl"`
	UpstreamArtefactSHA256   string `json:"upstreamArtefactSha256"`
	ServedURL                string `json:"servedUrl"`
	ServedArtefactSHA256     string `json:"servedArtefactSha256"`
}

func (routes mirrorMaterializationRoutes) createJob(writer http.ResponseWriter, request *http.Request) {
	if request == nil || request.Body == nil || !routes.browser.validSchemaRequest(request) || headerPresent(request, "Content-Encoding") ||
		headerPresent(request, "Idempotency-Key") || request.URL.ForceQuery || request.URL.RawQuery != "" {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body mirrorMaterialisationJobRequest
	if !decodeExactMirrorJSON(writer, request, &body, 10) {
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	job, err := routes.service.CreateMaterialisationJob(request.Context(), session, mirrormaterialization.MaterialisationJobInput{
		AssignmentID: body.AssignmentID, AssignmentRevision: body.AssignmentRevision, AssignmentDigest: body.AssignmentDigest,
		MaterialisationPlanID: body.MaterialisationPlanID, MaterialisationDigest: body.MaterialisationDigest,
		FormulaName: body.FormulaName, BottleTag: body.BottleTag, UpstreamURL: body.UpstreamURL,
		ArtefactSHA256: body.ArtefactSHA256, MirrorURL: body.MirrorURL,
	})
	if err != nil {
		writeMirrorMaterializationOwnerFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusCreated, mirrorMaterialisationJobResponse(job, "", 0, time.Time{}))
}

func (routes mirrorMaterializationRoutes) claimJob(writer http.ResponseWriter, request *http.Request) {
	if !validMirrorMaterialiserRequest(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body mirrorMaterialiserCredentialRequest
	if !decodeExactMirrorJSON(writer, request, &body, 0) {
		return
	}
	token, ok := materialiserBearerToken(request)
	if !ok {
		writeFailure(writer, FailureSet{Authentication: mirrormaterialization.ErrUnauthorized})
		return
	}
	claim, err := routes.service.ClaimMaterialisationJob(request.Context(), token)
	if err != nil {
		writeMirrorMaterializationOwnerFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, mirrorMaterialisationJobResponse(claim.Job, claim.LeaseID, claim.LeaseGeneration, claim.LeaseExpiresAt))
}

func mirrorMaterialisationJobResponse(job mirrormaterialization.MaterialisationJob, leaseID string, leaseGeneration uint64, leaseExpiresAt time.Time) map[string]any {
	value := map[string]any{
		"materialisationJobId": job.ID, "materialisationJobDigest": job.Digest,
		"assignmentId": job.AssignmentID, "assignmentRevision": job.AssignmentRevision, "assignmentDigest": job.AssignmentDigest,
		"materialisationPlanId": job.MaterialisationPlanID, "materialisationPlanDigest": job.MaterialisationDigest,
		"formulaName": job.FormulaName, "bottleTag": job.BottleTag, "upstreamUrl": job.UpstreamURL,
		"artefactSha256": job.ArtefactSHA256, "mirrorUrl": job.MirrorURL, "validUntil": job.ValidUntil.UTC().Format(time.RFC3339),
	}
	if leaseID != "" {
		value["claimLeaseId"] = leaseID
		value["claimLeaseGeneration"] = leaseGeneration
		value["claimLeaseExpiresAt"] = leaseExpiresAt.UTC().Format(time.RFC3339)
	}
	return value
}

func (routes mirrorMaterializationRoutes) issueCredential(writer http.ResponseWriter, request *http.Request) {
	if request == nil || request.Body == nil || !routes.browser.validSchemaRequest(request) ||
		headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.URL.ForceQuery || request.URL.RawQuery != "" {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body mirrorMaterialiserCredentialRequest
	if !decodeExactMirrorJSON(writer, request, &body, 0) {
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	credential, err := routes.service.IssueMaterialiserCredential(request.Context(), session)
	if err != nil {
		writeMirrorMaterializationOwnerFailure(writer, err)
		return
	}
	if !canonicalid.Valid(credential.ID) || len(credential.Token) != mirrormaterialization.MaterialiserTokenBytes || credential.ExpiresAt.IsZero() {
		writeFailure(writer, FailureSet{Dependency: errInvalidRequest})
		return
	}
	writeNoStoreJSON(writer, http.StatusCreated, map[string]any{
		"credentialId": credential.ID,
		"audience":     mirrormaterialization.MaterialiserAudience,
		"bearerToken":  base64.RawURLEncoding.EncodeToString(credential.Token),
		"expiresAt":    credential.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

func (routes mirrorMaterializationRoutes) revokeCredential(writer http.ResponseWriter, request *http.Request) {
	credentialID := ""
	if request != nil {
		credentialID = chi.URLParam(request, "credentialId")
	}
	if request == nil || request.Body == nil || !routes.browser.validSchemaRequest(request) ||
		headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.URL.ForceQuery || request.URL.RawQuery != "" ||
		!canonicalid.Valid(credentialID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body mirrorMaterialiserCredentialRequest
	if !decodeExactMirrorJSON(writer, request, &body, 0) {
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if err := routes.service.RevokeMaterialiserCredential(request.Context(), session, credentialID); err != nil {
		writeMirrorMaterializationOwnerFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func (routes mirrorMaterializationRoutes) readPins(writer http.ResponseWriter, request *http.Request) {
	if !validMirrorMaterialiserRequest(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	token, ok := materialiserBearerToken(request)
	if !ok {
		writeFailure(writer, FailureSet{Authentication: mirrormaterialization.ErrUnauthorized})
		return
	}
	var body struct {
		Base string `json:"mirrorBaseUrl"`
	}
	if !decodeExactMirrorJSON(writer, request, &body, 1) {
		return
	}
	pins, err := routes.service.ReadMirrorPins(request.Context(), token, body.Base)
	if err != nil {
		writeMirrorMaterializationOwnerFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, pins)
}

func (routes mirrorMaterializationRoutes) record(writer http.ResponseWriter, request *http.Request) {
	if !validMirrorMaterialiserRequest(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body mirrorMaterializationRecordRequest
	if !decodeExactMirrorJSON(writer, request, &body, 16) {
		return
	}
	token, ok := materialiserBearerToken(request)
	if !ok {
		writeFailure(writer, FailureSet{Authentication: mirrormaterialization.ErrUnauthorized})
		return
	}
	receipt := mirrormaterialization.MaterialisationReceipt{
		ID: body.MaterialisationRecordID, ReceiptID: body.ReceiptID, MaterialisationJobID: body.MaterialisationJobID,
		MaterialisationJobDigest: body.MaterialisationJobDigest, ClaimLeaseID: body.ClaimLeaseID, ClaimLeaseGeneration: body.ClaimLeaseGeneration,
		MaterialisationPlanID: body.MaterialisationPlanID,
		MaterialisationDigest: body.MaterialisationDigest, FormulaName: body.FormulaName, BottleTag: body.BottleTag,
		ArtefactSHA256: body.ArtefactSHA256, MirrorURL: body.MirrorURL, UpstreamURL: body.UpstreamURL,
		UpstreamArtefactSHA256: body.UpstreamArtefactSHA256, ServedURL: body.ServedURL,
		ServedArtefactSHA256: body.ServedArtefactSHA256,
	}
	if err := routes.service.RecordMaterialisation(request.Context(), token, receipt); err != nil {
		writeMirrorMaterializationOwnerFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusCreated)
}

func (routes mirrorMaterializationRoutes) admit(writer http.ResponseWriter, request *http.Request) {
	routes.admitOrGrant(writer, request, false)
}

func (routes mirrorMaterializationRoutes) grant(writer http.ResponseWriter, request *http.Request) {
	routes.admitOrGrant(writer, request, true)
}

func (routes mirrorMaterializationRoutes) admitOrGrant(writer http.ResponseWriter, request *http.Request, signed bool) {
	if request == nil || request.Body == nil || !exactSingletonHeader(request, "Content-Type", "application/json") ||
		headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.URL.ForceQuery || request.URL.RawQuery != "" {
		agentSchemaFailure(writer)
		return
	}
	raw, ok := readAgentMirrorArtefactBody(writer, request)
	if !ok {
		return
	}
	// The body is the protocol admission record (protocol batch 2026-11-29),
	// the same bytes the offer route returned to this endpoint.
	decoded, err := protocol.DecodeHomebrewMirrorArtefactAdmissionV1(raw)
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	admission := mirrormaterialization.AdmissionRequest{
		OperationID: decoded.OperationID, DeliveryAttemptID: decoded.DeliveryAttemptID, OfferDigest: decoded.OfferDigest,
		MaterialisationJobID: decoded.MaterialisationJobID, MaterialisationJobDigest: decoded.MaterialisationJobDigest,
		AssignmentID: decoded.AssignmentID, AssignmentRevision: decoded.AssignmentRevision, AssignmentDigest: decoded.AssignmentDigest,
		MaterialisationPlanID: decoded.MaterialisationPlanID, MaterialisationDigest: decoded.MaterialisationPlanDigest,
		FormulaName: decoded.FormulaName, BottleTag: decoded.BottleTag, ArtefactSHA256: decoded.ArtefactSHA256, MirrorURL: decoded.MirrorURL,
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	if _, err := routes.authority.Authorize(request.Context(), endpoint.SessionTokenDigest(digest)); err != nil {
		if errors.Is(err, ErrAgentSessionUnauthorized) {
			agentAuthenticationFailure(writer)
		} else {
			writeFailure(writer, FailureSet{Dependency: ErrAgentSessionUnavailable})
		}
		return
	}
	if signed {
		encoded, err := routes.service.GrantArtifactOperation(request.Context(), digest, admission)
		if err != nil {
			writeMirrorMaterializationAgentFailure(writer, err)
			return
		}
		writeMirrorArtefactJSON(writer, encoded)
		return
	}
	if err := routes.service.AdmitArtifactOperation(request.Context(), digest, admission); err != nil {
		writeMirrorMaterializationAgentFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

// offer answers an endpoint that holds a remote formula operation with the
// exact admission record for the newest verified mirror object it may use. It
// persists nothing; the admission route records the decision.
func (routes mirrorMaterializationRoutes) offer(writer http.ResponseWriter, request *http.Request) {
	if request == nil || request.Body == nil || !exactSingletonHeader(request, "Content-Type", "application/json") ||
		headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.URL.ForceQuery || request.URL.RawQuery != "" {
		agentSchemaFailure(writer)
		return
	}
	raw, ok := readAgentMirrorArtefactBody(writer, request)
	if !ok {
		return
	}
	offerRequest, err := protocol.DecodeHomebrewMirrorArtefactOfferRequestV1(raw)
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	if _, err := routes.authority.Authorize(request.Context(), endpoint.SessionTokenDigest(digest)); err != nil {
		if errors.Is(err, ErrAgentSessionUnauthorized) {
			agentAuthenticationFailure(writer)
		} else {
			writeFailure(writer, FailureSet{Dependency: ErrAgentSessionUnavailable})
		}
		return
	}
	offer, reason, err := routes.service.OfferArtifactOperation(request.Context(), digest, mirrormaterialization.OfferRequest{
		OperationID: offerRequest.OperationID, DeliveryAttemptID: offerRequest.DeliveryAttemptID,
		OfferDigest: offerRequest.OfferDigest, BottleTag: offerRequest.BottleTag,
	})
	if errors.Is(err, mirrormaterialization.ErrRefused) {
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "verified-mirror-artefact-unavailable", "reason": reason})
		return
	}
	if err != nil {
		writeMirrorMaterializationAgentFailure(writer, err)
		return
	}
	encoded, err := protocol.EncodeHomebrewMirrorArtefactAdmissionV1(protocol.HomebrewMirrorArtefactAdmissionV1{
		SchemaID: protocol.HomebrewMirrorArtefactAdmissionV1SchemaID, ProtocolVersion: protocol.HomebrewMirrorArtefactAdmissionV1ProtocolVersion,
		OperationID: offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
		MaterialisationJobID: offer.MaterialisationJobID, MaterialisationJobDigest: offer.MaterialisationJobDigest,
		AssignmentID: offer.AssignmentID, AssignmentRevision: offer.AssignmentRevision, AssignmentDigest: offer.AssignmentDigest,
		MaterialisationPlanID: offer.MaterialisationPlanID, MaterialisationPlanDigest: offer.MaterialisationDigest,
		FormulaName: offer.FormulaName, BottleTag: offer.BottleTag, ArtefactSHA256: offer.ArtefactSHA256, MirrorURL: offer.MirrorURL,
	})
	if err != nil {
		// A stored object outside the protocol grammar is never offered.
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "verified-mirror-artefact-unavailable", "reason": "artefact-not-encodable"})
		return
	}
	writeMirrorArtefactJSON(writer, encoded)
}

func writeMirrorArtefactJSON(writer http.ResponseWriter, encoded []byte) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(encoded) // #nosec G705 -- strict protocol bytes.
}

func readAgentMirrorArtefactBody(writer http.ResponseWriter, request *http.Request) ([]byte, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, int64(protocol.HomebrewMirrorArtefactAdmissionV1IngressBytes)))
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return nil, false
	}
	return raw, true
}

func validMirrorMaterialiserRequest(request *http.Request) bool {
	return request != nil && request.Body != nil && exactSingletonHeader(request, "Content-Type", "application/json") &&
		!headerPresent(request, "Content-Encoding") && !headerPresent(request, "Idempotency-Key") && !headerPresent(request, "Transfer-Encoding") &&
		!request.URL.ForceQuery && request.URL.RawQuery == ""
}

func materialiserBearerToken(request *http.Request) ([]byte, bool) {
	value, ok := exactSingletonHeaderValue(request, "Authorization")
	const prefix = "Bearer "
	if !ok || !strings.HasPrefix(value, prefix) || len(value) == len(prefix) {
		return nil, false
	}
	token, err := base64.RawURLEncoding.DecodeString(value[len(prefix):])
	if err != nil || len(token) != mirrormaterialization.MaterialiserTokenBytes || base64.RawURLEncoding.EncodeToString(token) != value[len(prefix):] {
		return nil, false
	}
	return token, true
}

func decodeExactMirrorJSON(writer http.ResponseWriter, request *http.Request, target any, fields int) bool {
	raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, mirrorMaterializationIngressBytes))
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return false
	}
	count, exact := mirrorJSONFieldCount(trimmed)
	if !exact || count != fields {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return false
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(trimmed, &object) != nil || len(object) != fields {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return false
	}
	for _, value := range object {
		if value == nil || bytes.Equal(value, []byte("null")) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return false
		}
	}
	return true
}

func mirrorJSONFieldCount(raw []byte) (int, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return 0, false
	}
	seen := make(map[string]struct{})
	for decoder.More() {
		keyToken, err := decoder.Token()
		key, ok := keyToken.(string)
		if err != nil || !ok {
			return 0, false
		}
		if _, exists := seen[key]; exists {
			return 0, false
		}
		seen[key] = struct{}{}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return 0, false
		}
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return 0, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return 0, false
	}
	return len(seen), true
}

func writeMirrorMaterializationOwnerFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, mirrormaterialization.ErrInvalidInput):
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, mirrormaterialization.ErrUnauthorized):
		writeFailure(writer, FailureSet{Authentication: err})
	case errors.Is(err, mirrormaterialization.ErrConflict):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "mirror-materialisation-conflict"})
	case errors.Is(err, mirrormaterialization.ErrRefused):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "no-claimable-materialisation-job"})
	default:
		writeFailure(writer, FailureSet{Dependency: mirrormaterialization.ErrUnavailable})
	}
}

func writeMirrorMaterializationAgentFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, mirrormaterialization.ErrInvalidInput):
		agentSchemaFailure(writer)
	case errors.Is(err, mirrormaterialization.ErrUnauthorized):
		agentAuthenticationFailure(writer)
	case errors.Is(err, mirrormaterialization.ErrConflict):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "mirror-admission-conflict"})
	case errors.Is(err, mirrormaterialization.ErrRefused):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "verified-mirror-artefact-unavailable"})
	default:
		writeFailure(writer, FailureSet{Dependency: mirrormaterialization.ErrUnavailable})
	}
}
