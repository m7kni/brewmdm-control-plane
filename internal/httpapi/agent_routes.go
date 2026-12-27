package httpapi

// Router composition mounts this closed adapter only when every production
// authority dependency is present.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
)

type AgentClaimInitiator interface {
	Initiate(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error)
}
type AgentClaimChallenges interface {
	Issue(context.Context, endpoint.ClaimConsumptionChallengeRequest) (endpoint.ClaimConsumptionChallenge, error)
}
type AgentClaimCompleter interface {
	Complete(context.Context, endpoint.ClaimCompletionRequest, endpoint.EnrollmentCommitmentVerifier) (endpoint.ClaimCompletionResult, error)
}
type AgentAuthenticationChallenges interface {
	Issue(context.Context, device.AuthenticationChallengeRequest) (device.AuthenticationChallenge, error)
}
type AgentAuthenticationSessions interface {
	Complete(context.Context, device.AuthenticationSessionRequest, endpoint.ProofVerifier) (device.AuthenticationSessionResult, error)
}
type AgentPreapprovalVerifier interface {
	VerifyPreapproval(context.Context, endpoint.ClaimProofRequest, endpoint.ProofVerifier) error
}
type AgentPreauthorizedClaimInitiator interface {
	InitiatePreauthorized(context.Context, endpoint.PreauthorizedClaimInitiationInput) (endpoint.PreauthorizedClaimInitiationResult, error)
}

type AgentRoutesConfig struct {
	Initiator                AgentClaimInitiator
	Preapproval              AgentPreapprovalVerifier
	Challenges               AgentClaimChallenges
	Completer                AgentClaimCompleter
	AuthenticationChallenges AgentAuthenticationChallenges
	AuthenticationSessions   AgentAuthenticationSessions
	PreauthorizedClaims      AgentPreauthorizedClaimInitiator
	PublicOrigin             string
}

func MountAgentRoutes(router chi.Router, config AgentRoutesConfig) error {
	if router == nil || config.Initiator == nil || config.Preapproval == nil || config.Challenges == nil || config.Completer == nil || config.AuthenticationChallenges == nil || config.AuthenticationSessions == nil || !validHTTPSOrigin(config.PublicOrigin) {
		return errors.New("complete agent route dependencies are required")
	}
	routes := agentRoutes{config: config, claimRate: newPublicRate(claimRatePerAddress, claimRateShared)}
	router.Post("/agent/v1/enrollment/claims", routes.claims)
	router.Post("/agent/v1/enrollment/challenges", routes.enrollmentChallenge)
	router.Post(readerSelectionPath, routes.readerSelection)
	router.Post("/agent/v1/enrollment/complete", routes.enrollmentComplete)
	router.Post("/agent/v1/authentication/challenges", routes.authenticationChallenge)
	router.Post("/agent/v1/authentication/session", routes.authenticationSession)
	return nil
}

type agentRoutes struct {
	config AgentRoutesConfig
	// claimRate bounds anonymous writes to the Owner's approval queue.
	claimRate publicRate
}

func (routes agentRoutes) claims(writer http.ResponseWriter, request *http.Request) {
	raw, ok := readAgentBody(writer, request, int64(deviceauthv2.DeviceAuthenticationV2EnrollmentIngressBytes))
	if !ok {
		return
	}
	// The body names its own revision, and that choice is final: bytes one
	// decoder refuses are never tried with the other.
	if agentProtocolVersion(raw) == "3" {
		routes.preauthorizedClaimV3(writer, request, raw)
		return
	}
	decoded, err := deviceauthv2.DecodeDeviceEnrollmentTransportV2(raw)
	if err != nil {
		agentSchemaFailure(writer)
		return
	}
	if decoded["messageType"] == "preauthorized-claim-initiation" {
		routes.preauthorizedClaim(writer, request, decoded)
		return
	}
	if decoded["messageType"] != "interactive-claim-initiation" {
		agentSchemaFailure(writer)
		return
	}
	// Only a pre-authorised claim may start on the device origin. An
	// anonymous caller must not be able to write to the owner's queue there.
	if request.Context().Value(deviceHostAgentRequestKey{}) == true {
		writer.Header().Set("Cache-Control", "no-store")
		http.NotFound(writer, request)
		return
	}
	name, nameOK := decoded["proposedDeviceName"].(string)
	publicKey, keyOK := decoded["publicKey"].(string)
	placement, placementOK := nullableText(decoded["proposedPlacement"])
	variantText, variantTextOK := decoded["endpointUpdateVariant"].(string)
	variant, variantOK := updatevariant.Parse(variantText)
	if !nameOK || !keyOK || !placementOK || !variantTextOK || !variantOK {
		agentSchemaFailure(writer)
		return
	}
	if !routes.claimRate.admit(writer, request) {
		return
	}
	result, err := routes.config.Initiator.Initiate(request.Context(), endpoint.ClaimInitiationInput{ProposedName: name, ProposedPlacement: placement, PublicKey: publicKey, EndpointUpdateVariant: variant, UnsignedBody: raw})
	if err != nil {
		writeClaimCreationFailure(writer, err)
		return
	}
	if !validAgentInitiation(result) {
		writeClaimCreationFailure(writer, errors.New("invalid initiation result"))
		return
	}
	value := map[string]any{
		"messageType": "interactive-claim-created", "protocolVersion": deviceauthv2.DeviceAuthenticationV2ProtocolVersion, "instanceId": result.InstanceID,
		"claimId": result.ClaimID, "claimSecret": result.ClaimSecret, "locatorCode": result.LocatorCode, "verificationUri": routes.config.PublicOrigin + "/activate-device?code=" + result.LocatorCode, "expiresAt": unix(result.ClaimExpiresAt),
		"proofKind": "enrollment-key-possession", "challenge": result.Challenge, "challengeId": result.ChallengeID, "deviceId": result.DeviceID, "keyId": result.KeyID, "method": "POST", "registeredRoute": "/agent/v1/enrollment/complete", "issuedAt": unix(result.IssuedAt), "challengeExpiresAt": unix(result.ChallengeExpiresAt), "bodyDigest": base64.RawURLEncoding.EncodeToString(result.BodyDigest),
	}
	if !validEnrollmentProtocolMessage(value) {
		writeClaimCreationFailure(writer, errors.New("invalid initiation response"))
		return
	}
	writeNoStoreJSON(writer, http.StatusCreated, value)
}

func (routes agentRoutes) preauthorizedClaim(writer http.ResponseWriter, request *http.Request, decoded map[string]any) {
	if routes.config.PreauthorizedClaims == nil {
		writePreauthorizedAgentFailure(writer, endpoint.ErrPreauthorizedEnrollmentForbidden)
		return
	}
	name, nameOK := decoded["proposedDeviceName"].(string)
	publicKey, keyOK := decoded["publicKey"].(string)
	variant, variantOK := decoded["endpointUpdateVariant"].(string)
	capability, capabilityOK := decoded["preAuthorization"].(string)
	if !nameOK || !keyOK || !variantOK || !capabilityOK {
		agentSchemaFailure(writer)
		return
	}
	// Optional: the decoder admits both or neither, and never an empty value.
	serialNumber, _ := decoded["serialNumber"].(string)
	hardwareUUID, _ := decoded["hardwareUuid"].(string)
	routes.redeemToken(writer, request, endpoint.PreauthorizedClaimInitiationInput{
		EndpointUpdateVariant: variant, ProposedName: name, PublicKey: publicKey, PreAuthorization: capability,
		SerialNumber: serialNumber, HardwareUUID: hardwareUUID,
	})
}

// preauthorizedClaimV3 takes a claim that names its platform and key custody.
// Only a token claim has a version 3 here, so any other message is refused.
func (routes agentRoutes) preauthorizedClaimV3(writer http.ResponseWriter, request *http.Request, raw []byte) {
	initiation, err := deviceauthv2.DecodePreauthorisedClaimInitiationV3(raw)
	if err != nil {
		agentSchemaFailure(writer)
		return
	}
	if routes.config.PreauthorizedClaims == nil {
		writePreauthorizedAgentFailure(writer, endpoint.ErrPreauthorizedEnrollmentForbidden)
		return
	}
	input := endpoint.PreauthorizedClaimInitiationInput{
		EndpointUpdateVariant: string(initiation.EndpointUpdateVariant), ProposedName: initiation.ProposedDeviceName,
		PublicKey: initiation.PublicKey, PreAuthorization: initiation.PreAuthorization,
		Platform: initiation.Platform, DeviceIdentityCustody: initiation.DeviceIdentityCustody,
	}
	// The decoder admits both or neither.
	if initiation.SerialNumber != nil && initiation.HardwareUUID != nil {
		input.SerialNumber, input.HardwareUUID = *initiation.SerialNumber, *initiation.HardwareUUID
	}
	routes.redeemToken(writer, request, input)
}

// redeemToken answers a token claim. Both revisions get the same answer, whose
// body digest covers the revision the claim was made in.
func (routes agentRoutes) redeemToken(writer http.ResponseWriter, request *http.Request, input endpoint.PreauthorizedClaimInitiationInput) {
	result, err := routes.config.PreauthorizedClaims.InitiatePreauthorized(request.Context(), input)
	if err != nil {
		writePreauthorizedAgentFailure(writer, err)
		return
	}
	if result.Message == nil || !validEnrollmentProtocolMessage(result.Message) || result.Message["messageType"] != "preauthorized-claim-created" {
		writePreauthorizedAgentFailure(writer, endpoint.ErrPreauthorizedEnrollmentUnavailable)
		return
	}
	status := http.StatusOK
	if result.Created {
		status = http.StatusCreated
	}
	writePreauthorizedJSON(writer, status, result.Message)
}

const readerSelectionPath = "/agent/v1/enrollment/reader-selection"

type interactiveSelectionReader interface {
	ReaderSelection(context.Context, string, endpoint.ClaimSecretDigest) (*enrollmentcommitment.ReaderSelection, error)
}

func (routes agentRoutes) readerSelection(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if request.Context().Value(deviceHostAgentRequestKey{}) == true {
		http.NotFound(writer, request)
		return
	}
	if request.URL.RawQuery != "" || request.URL.ForceQuery || !exactSingletonHeader(request, "Content-Type", "application/json") {
		agentSchemaFailure(writer)
		return
	}
	if _, ok := readStrictBody(writer, request, emptyObject, int64(enrollmentcommitment.DeviceEnrollmentCommitmentV1IngressBytes)); !ok {
		return
	}
	claim, secret, ok := agentClaimCredentials(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	reader, ok := routes.config.Challenges.(interactiveSelectionReader)
	if !ok {
		writeFailure(writer, FailureSet{Authorization: endpoint.ErrReaderSelectionRefused})
		return
	}
	selection, err := reader.ReaderSelection(request.Context(), claim, secret)
	switch {
	case errors.Is(err, endpoint.ErrClaimUnavailable):
		agentAuthenticationFailure(writer)
	case err != nil:
		writeFailure(writer, FailureSet{Authorization: endpoint.ErrReaderSelectionRefused})
	case selection == nil:
		writeNoStoreEmpty(writer, http.StatusNoContent)
	default:
		raw, err := json.Marshal(selection)
		if err != nil || selection.ClaimID != claim {
			writeFailure(writer, FailureSet{Authorization: endpoint.ErrReaderSelectionRefused})
			return
		}
		if _, err := enrollmentcommitment.DecodeReaderSelection(raw); err != nil {
			writeFailure(writer, FailureSet{Authorization: endpoint.ErrReaderSelectionRefused})
			return
		}
		writeNoStoreJSON(writer, http.StatusOK, selection)
	}
}

func (routes agentRoutes) enrollmentChallenge(writer http.ResponseWriter, request *http.Request) {
	raw, ok := readAgentBody(writer, request, int64(deviceauthv2.DeviceAuthenticationV2EnrollmentIngressBytes))
	if !ok {
		return
	}
	// This only refuses a body that is no proposal at all. The stored claim, not
	// the body, says which revision it must be.
	if !knownEnrollmentProposal(raw) {
		agentSchemaFailure(writer)
		return
	}
	claimID, secret, ok := agentClaimCredentials(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	result, err := routes.config.Challenges.Issue(request.Context(), endpoint.ClaimConsumptionChallengeRequest{ClaimID: claimID, SecretDigest: secret, UnsignedBody: raw})
	if err != nil {
		writeCredentialedEnrollmentFailure(writer, err)
		return
	}
	if result.ClaimID != claimID || !lifetime(result.IssuedAt, result.ExpiresAt, time.Duration(deviceauthv2.DeviceAuthenticationV2ClaimConsumptionChallengeLifetimeSeconds)*time.Second) || !validAgentChallenge(result.InstanceID, result.DeviceID, result.KeyID, result.ChallengeID, result.Challenge, result.BodyDigest) || (result.DeviceIdentityCustody == "" && !validPlatformPrefixProposal(result.Platform, result.HomebrewPrefix)) {
		writeCredentialedEnrollmentFailure(writer, errors.New("invalid challenge result"))
		return
	}
	epoch, ok := positiveEpoch(result.ExpectedPolicyKeyEpoch)
	if !ok || result.DeviceAuthorityVersion <= 0 {
		writeCredentialedEnrollmentFailure(writer, errors.New("invalid challenge response"))
		return
	}
	issuedAt, expiresAt := result.IssuedAt.Unix(), result.ExpiresAt.Unix()
	if issuedAt < 0 || expiresAt < 0 || uint64(issuedAt) > enrollmentcommitment.DeviceEnrollmentCommitmentV1MaximumUnixSeconds || uint64(expiresAt) > enrollmentcommitment.DeviceEnrollmentCommitmentV1MaximumUnixSeconds {
		writeCredentialedEnrollmentFailure(writer, errors.New("invalid challenge response"))
		return
	}
	const messageType = "enrollment-commitment-challenge"
	envelope := enrollmentcommitment.SignedEnvelope{
		ProtocolVersion:        uint8(enrollmentcommitment.DeviceEnrollmentCommitmentV1ProtocolVersion),
		InstanceID:             result.InstanceID,
		ProofKind:              enrollmentcommitment.DeviceEnrollmentCommitmentV1ProofKind,
		Challenge:              result.Challenge,
		ChallengeID:            result.ChallengeID,
		DeviceID:               result.DeviceID,
		KeyID:                  result.KeyID,
		DeviceAuthorityVersion: uint64(result.DeviceAuthorityVersion),
		ExpectedPolicyKeyEpoch: epoch,
		Platform:               result.Platform,
		HomebrewPrefix:         result.HomebrewPrefix,
		Method:                 enrollmentcommitment.DeviceEnrollmentCommitmentV1Method,
		RegisteredRoute:        enrollmentcommitment.DeviceEnrollmentCommitmentV1RegisteredRoute,
		IssuedAt:               uint64(issuedAt),
		ExpiresAt:              uint64(expiresAt),
		BodyDigest:             base64.RawURLEncoding.EncodeToString(result.BodyDigest),
	}
	var value any = enrollmentcommitment.Challenge{MessageType: messageType, SignedEnvelope: envelope}
	decode := func(raw []byte) error { _, err := enrollmentcommitment.DecodeChallengeTransport(raw); return err }
	if result.DeviceIdentityCustody != "" {
		envelope.ProtocolVersion = enrollmentcommitment.DeviceEnrollmentCommitmentV2ProtocolVersion
		value = enrollmentcommitment.ChallengeV2{MessageType: messageType, SignedEnvelopeV2: enrollmentcommitment.SignedEnvelopeV2{
			SignedEnvelope: envelope, DeviceIdentityCustody: result.DeviceIdentityCustody,
		}}
		decode = func(raw []byte) error { _, err := enrollmentcommitment.DecodeChallengeTransportV2(raw); return err }
	}
	rawValue, err := json.Marshal(value)
	if err != nil || decode(rawValue) != nil {
		writeCredentialedEnrollmentFailure(writer, errors.New("invalid challenge response"))
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, value)
}

func (routes agentRoutes) enrollmentComplete(writer http.ResponseWriter, request *http.Request) {
	key, hasKey := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if hasHeader(request, "Idempotency-Key") && (!hasKey || !validAgentIdempotencyKey(key)) {
		agentSchemaFailure(writer)
		return
	}
	if !hasKey {
		submission, raw, ok := agentProofSubmission(writer, request)
		if !ok {
			return
		}
		claimID, secret, credentialsOK := agentClaimCredentials(request)
		if !credentialsOK {
			agentAuthenticationFailure(writer)
			return
		}
		verifier := endpoint.NewDeviceAuthV2Verifier(submission)
		if err := routes.config.Preapproval.VerifyPreapproval(request.Context(), endpoint.ClaimProofRequest{ClaimID: claimID, SecretDigest: secret, UnsignedBody: raw}, verifier); err != nil {
			writeCredentialedEnrollmentFailure(writer, err)
			return
		}
		writeNoStoreEmpty(writer, http.StatusNoContent)
		return
	}
	raw, ok := readAgentBody(writer, request, int64(enrollmentcommitment.DeviceEnrollmentCommitmentV1IngressBytes))
	if !ok {
		return
	}
	// The verifier refuses a submission whose revision is not the claim's.
	var submission enrollmentcommitment.Submission
	var verifier endpoint.EnrollmentCommitmentVerifier
	var submissionV2 *enrollmentcommitment.SubmissionV2
	if agentProtocolVersion(raw) == "2" {
		value, err := enrollmentcommitment.DecodeSubmissionTransportV2(raw)
		if err != nil {
			agentSchemaFailure(writer)
			return
		}
		submissionV2, verifier = &value, endpoint.NewEnrollmentCommitmentV2Verifier(value)
	} else {
		value, err := enrollmentcommitment.DecodeSubmissionTransport(raw)
		if err != nil {
			agentSchemaFailure(writer)
			return
		}
		submission, verifier = value, endpoint.NewEnrollmentCommitmentVerifier(value)
	}
	claimID, secret, credentialsOK := agentClaimCredentials(request)
	if !credentialsOK {
		agentAuthenticationFailure(writer)
		return
	}
	digest := sha256.Sum256([]byte("brewmdm.enrollment.idempotency/v1\x00" + key))
	result, err := routes.config.Completer.Complete(request.Context(), endpoint.ClaimCompletionRequest{ClaimID: claimID, SecretDigest: secret, IdempotencyDigest: endpoint.IdempotencyDigest(digest[:]), UnsignedBody: raw}, verifier)
	if err != nil {
		writeCredentialedEnrollmentFailure(writer, err)
		return
	}
	if submissionV2 != nil {
		completion, err := enrollmentCompletionV2(result, claimID, *submissionV2)
		if err != nil {
			writeCredentialedEnrollmentFailure(writer, err)
			return
		}
		writeNoStoreJSON(writer, http.StatusOK, completion)
		return
	}
	if !validEnrollmentCompletion(result, claimID, submission) {
		writeCredentialedEnrollmentFailure(writer, errors.New("invalid completion result"))
		return
	}
	routes.writeEnrollmentCompletion(writer, result)
}

func (routes agentRoutes) authenticationChallenge(writer http.ResponseWriter, request *http.Request) {
	raw, ok := readAgentBody(writer, request, int64(deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes))
	if !ok {
		return
	}
	candidate, err := device.DecodeAuthenticationCandidate(raw)
	if err != nil {
		agentSchemaFailure(writer)
		return
	}
	result, err := routes.config.AuthenticationChallenges.Issue(request.Context(), device.AuthenticationChallengeRequest{UnsignedBody: bytes.Clone(raw)})
	if err != nil {
		writeDeviceAuthenticationFailure(writer, err)
		return
	}
	if result.DeviceID != candidate.DeviceID || result.KeyID != candidate.KeyID || !lifetime(result.IssuedAt, result.ExpiresAt, time.Duration(deviceauthv2.DeviceAuthenticationV2AuthenticationChallengeLifetimeSeconds)*time.Second) || !validAgentChallenge(result.InstanceID, result.DeviceID, result.KeyID, result.ChallengeID, result.Challenge, result.BodyDigest) {
		writeDeviceAuthenticationFailure(writer, errors.New("invalid challenge result"))
		return
	}
	value := proofChallengeResponse(result.InstanceID, "device-session", result.Challenge, result.ChallengeID, result.DeviceID, result.KeyID, result.IssuedAt, result.ExpiresAt, result.BodyDigest)
	if !validAuthenticationProtocolMessage(value) {
		writeDeviceAuthenticationFailure(writer, errors.New("invalid challenge response"))
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, value)
}

func (routes agentRoutes) authenticationSession(writer http.ResponseWriter, request *http.Request) {
	submission, raw, ok := agentProofSubmission(writer, request)
	if !ok {
		return
	}
	key, ok := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	if !ok || !validAgentIdempotencyKey(key) {
		agentSchemaFailure(writer)
		return
	}
	digest := sha256.Sum256([]byte("brewmdm.device-session.idempotency/v1\x00" + key))
	result, err := routes.config.AuthenticationSessions.Complete(request.Context(), device.AuthenticationSessionRequest{DeviceID: submission.DeviceID, KeyID: submission.KeyID, ChallengeID: submission.ChallengeID, IdempotencyDigest: endpoint.IdempotencyDigest(digest[:]), UnsignedBody: raw}, endpoint.NewDeviceAuthV2Verifier(submission))
	if err != nil {
		writeDeviceAuthenticationFailure(writer, err)
		return
	}
	if !validAuthenticationCompletion(result, submission) {
		writeDeviceAuthenticationFailure(writer, errors.New("invalid session result"))
		return
	}
	routes.writeAuthenticationSession(writer, result)
}

func (routes agentRoutes) writeEnrollmentCompletion(writer http.ResponseWriter, result endpoint.ClaimCompletionResult) {
	value := map[string]any{"credentialState": result.CredentialState, "receipt": enrollmentReceiptResponse(result.Receipt)}
	if result.CredentialState == endpoint.CredentialIssued {
		session := sessionResponse(result.SessionToken, result.Receipt.EnrolledAt, result.Receipt.SessionIdleExpiresAt, result.Receipt.SessionAbsoluteExpiresAt)
		if !validAuthenticationProtocolMessage(session) {
			writeCredentialedEnrollmentFailure(writer, errors.New("invalid session response"))
			return
		}
		value["session"] = session
	}
	writeNoStoreJSON(writer, http.StatusOK, value)
}

func (routes agentRoutes) writeAuthenticationSession(writer http.ResponseWriter, result device.AuthenticationSessionResult) {
	value := map[string]any{"credentialState": result.CredentialState, "receipt": authenticationReceiptResponse(result.Receipt)}
	if result.CredentialState == endpoint.CredentialIssued {
		session := sessionResponse(result.SessionToken, result.Receipt.IssuedAt, result.Receipt.IdleExpiresAt, result.Receipt.AbsoluteExpiresAt)
		if !validAuthenticationProtocolMessage(session) {
			writeDeviceAuthenticationFailure(writer, errors.New("invalid session response"))
			return
		}
		value["session"] = session
	}
	writeNoStoreJSON(writer, http.StatusOK, value)
}

func enrollmentReceiptResponse(receipt endpoint.EnrollmentReceipt) map[string]any {
	return map[string]any{"instanceId": receipt.InstanceID, "claimId": receipt.ClaimID, "deviceId": receipt.DeviceID, "keyId": receipt.KeyID, "sessionId": receipt.SessionID, "deviceName": receipt.DeviceName, "placement": receipt.Placement, "deviceAuthorityVersion": receipt.DeviceAuthorityVersion, "expectedPolicyKeyEpoch": receipt.ExpectedPolicyKeyEpoch, "enrolledAt": agentTimestamp(receipt.EnrolledAt), "sessionIdleExpiresAt": agentTimestamp(receipt.SessionIdleExpiresAt), "sessionAbsoluteExpiresAt": agentTimestamp(receipt.SessionAbsoluteExpiresAt)}
}
func authenticationReceiptResponse(receipt device.AuthenticationSessionReceipt) map[string]any {
	return map[string]any{"instanceId": receipt.InstanceID, "deviceId": receipt.DeviceID, "keyId": receipt.KeyID, "challengeId": receipt.ChallengeID, "sessionId": receipt.SessionID, "issuedAt": agentTimestamp(receipt.IssuedAt), "idleExpiresAt": agentTimestamp(receipt.IdleExpiresAt), "absoluteExpiresAt": agentTimestamp(receipt.AbsoluteExpiresAt)}
}

func agentProofSubmission(writer http.ResponseWriter, request *http.Request) (endpoint.CompactProofSubmission, []byte, bool) {
	raw, ok := readAgentBody(writer, request, int64(deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes))
	if !ok {
		return endpoint.CompactProofSubmission{}, nil, false
	}
	decoded, err := deviceauthv2.DecodeDeviceAuthenticationTransportV2(raw)
	if err != nil || decoded["messageType"] != "proof-submission" {
		agentSchemaFailure(writer)
		return endpoint.CompactProofSubmission{}, nil, false
	}
	rawChallenge, rOK := decoded["challenge"].(string)
	challenge, cOK := decoded["challengeId"].(string)
	deviceID, dOK := decoded["deviceId"].(string)
	keyID, kOK := decoded["keyId"].(string)
	bodyDigest, bOK := decoded["bodyDigest"].(string)
	signature, sOK := decoded["signature"].(string)
	if !rOK || !cOK || !dOK || !kOK || !bOK || !sOK {
		agentSchemaFailure(writer)
		return endpoint.CompactProofSubmission{}, nil, false
	}
	return endpoint.CompactProofSubmission{Challenge: rawChallenge, ChallengeID: challenge, DeviceID: deviceID, KeyID: keyID, BodyDigest: bodyDigest, Signature: signature}, raw, true
}

func readAgentBody(writer http.ResponseWriter, request *http.Request, maximum int64) ([]byte, bool) {
	if !exactSingletonHeader(request, "Content-Type", "application/json") || request.Body == nil {
		agentSchemaFailure(writer)
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		agentSchemaFailure(writer)
		return nil, false
	}
	return raw, true
}

// agentProtocolVersion reads the protocolVersion a body declares, as written, so
// that its one decoder can be chosen. It is empty for a body that is not an
// object, or has no single number there. The chosen decoder still checks every
// byte, so an empty answer goes to the oldest one and is refused by it.
func agentProtocolVersion(raw []byte) string {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return ""
	}
	version := ""
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return ""
		}
		var member json.RawMessage
		if decoder.Decode(&member) != nil {
			return ""
		}
		if name != "protocolVersion" {
			continue
		}
		if version != "" {
			return ""
		}
		version = string(member)
	}
	return version
}

func knownEnrollmentProposal(raw []byte) bool {
	if proposal, err := enrollmentcommitment.DecodePlatformPrefixProposal(raw); err == nil && proposal.Platform == "macos" {
		return true
	}
	if _, err := enrollmentcommitment.DecodePairedProposal(raw); err == nil {
		return true
	}
	_, err := enrollmentcommitment.DecodePlatformPrefixProposalV2(raw)
	return err == nil
}
func agentClaimCredentials(request *http.Request) (string, endpoint.ClaimSecretDigest, bool) {
	claimID, idOK := exactSingletonHeaderValue(request, "BrewMDM-Claim-Id")
	authorization, authOK := exactSingletonHeaderValue(request, "Authorization")
	const prefix = "BrewMDM-Claim "
	if !idOK || !authOK || !canonicalid.Valid(claimID) || len(authorization) <= len(prefix) || authorization[:len(prefix)] != prefix {
		return "", nil, false
	}
	secret, err := base64.RawURLEncoding.DecodeString(authorization[len(prefix):])
	if err != nil || base64.RawURLEncoding.EncodeToString(secret) != authorization[len(prefix):] || len(secret) != int(deviceauthv2.DeviceAuthenticationV2CredentialBytes) {
		return "", nil, false
	}
	digest := sha256.Sum256(secret)
	return claimID, endpoint.ClaimSecretDigest(digest[:]), true
}
func proofChallengeResponse(instanceID, kind, challenge, challengeID, deviceID, keyID string, issued, expires time.Time, digest endpoint.BodyDigest) map[string]any {
	return map[string]any{"messageType": "proof-challenge", "protocolVersion": deviceauthv2.DeviceAuthenticationV2ProtocolVersion, "instanceId": instanceID, "proofKind": kind, "challenge": challenge, "challengeId": challengeID, "deviceId": deviceID, "keyId": keyID, "method": "POST", "registeredRoute": map[string]string{"enrollment-key-possession": "/agent/v1/enrollment/complete", "device-session": "/agent/v1/authentication/session"}[kind], "issuedAt": unix(issued), "expiresAt": unix(expires), "bodyDigest": base64.RawURLEncoding.EncodeToString(digest)}
}
func sessionResponse(token string, issued, idle, expires time.Time) map[string]any {
	return map[string]any{"messageType": "device-session", "protocolVersion": deviceauthv2.DeviceAuthenticationV2ProtocolVersion, "authorizationScheme": "Bearer", "sessionToken": token, "issuedAt": unix(issued), "idleExpiresAt": unix(idle), "expiresAt": unix(expires)}
}
func nullableText(value any) (string, bool) {
	if value == nil {
		return "", true
	}
	result, ok := value.(string)
	return result, ok
}
func unix(value time.Time) int64 { return value.UTC().Unix() }
func agentTimestamp(value time.Time) string {
	return value.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05.000Z")
}
func validAgentInitiation(value endpoint.ClaimInitiationResult) bool {
	return canonicalid.Valid(value.InstanceID) && canonicalid.Valid(value.ClaimID) && canonicalid.Valid(value.DeviceID) && canonicalid.Valid(value.KeyID) && canonicalid.Valid(value.ChallengeID) && canonical32(value.ClaimSecret) && len(value.LocatorCode) == 8 && canonical32(value.Challenge) && len(value.BodyDigest) == 32 && lifetime(value.IssuedAt, value.ChallengeExpiresAt, time.Duration(deviceauthv2.DeviceAuthenticationV2PreApprovalChallengeLifetimeSeconds)*time.Second) && lifetime(value.IssuedAt, value.ClaimExpiresAt, time.Duration(deviceauthv2.DeviceAuthenticationV2InteractiveClaimLifetimeSeconds)*time.Second)
}
func validAgentChallenge(instanceID, deviceID, keyID, challengeID, challenge string, digest endpoint.BodyDigest) bool {
	return canonicalid.Valid(instanceID) && canonicalid.Valid(deviceID) && canonicalid.Valid(keyID) && canonicalid.Valid(challengeID) && canonical32(challenge) && len(digest) == 32
}
func validPlatformPrefixProposal(platform, homebrewPrefix string) bool {
	raw := []byte(`{"platform":` + strconv.Quote(platform) + `,"homebrewPrefix":` + strconv.Quote(homebrewPrefix) + `}`)
	proposal, err := enrollmentcommitment.DecodePlatformPrefixProposal(raw)
	return err == nil && proposal.Platform == "macos" && proposal.Platform == platform && proposal.HomebrewPrefix == homebrewPrefix
}
func canonical32(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == value
}
func validAgentIdempotencyKey(value string) bool {
	if len(value) < 16 || len(value) > 128 {
		return false
	}
	for _, character := range []byte(value) {
		if character < '!' || character > '~' {
			return false
		}
	}
	return true
}
func validEnrollmentProtocolMessage(value map[string]any) bool {
	raw, err := json.Marshal(value)
	if err != nil {
		return false
	}
	_, err = deviceauthv2.DecodeDeviceEnrollmentTransportV2(raw)
	return err == nil
}
func validAuthenticationProtocolMessage(value map[string]any) bool {
	raw, err := json.Marshal(value)
	if err != nil {
		return false
	}
	_, err = deviceauthv2.DecodeDeviceAuthenticationTransportV2(raw)
	return err == nil
}

// enrollmentCompletionV2 is the answer to a commitment v2. A replay carries the
// stored receipt and no session.
func enrollmentCompletionV2(result endpoint.ClaimCompletionResult, claimID string, proof enrollmentcommitment.SubmissionV2) (enrollmentcommitment.CompletionV2, error) {
	invalid := errors.New("invalid completion result")
	if result.ReceiptV2 == nil {
		return enrollmentcommitment.CompletionV2{}, invalid
	}
	receipt := *result.ReceiptV2
	completion := enrollmentcommitment.CompletionV2{CredentialState: string(result.CredentialState), Receipt: receipt}
	if result.CredentialState == endpoint.CredentialIssued {
		completion.Session = &enrollmentcommitment.SessionV2{
			MessageType: "device-session", ProtocolVersion: uint8(deviceauthv2.DeviceAuthenticationV2ProtocolVersion), AuthorizationScheme: "Bearer",
			SessionToken: result.SessionToken, IssuedAt: receipt.EnrolledAt, IdleExpiresAt: receipt.SessionIdleExpiresAt, ExpiresAt: receipt.SessionAbsoluteExpiresAt,
		}
	}
	if completion.Validate() != nil || receipt.ClaimID != claimID || receipt.DeviceID != proof.DeviceID || receipt.KeyID != proof.KeyID ||
		receipt.DeviceAuthorityVersion != proof.DeviceAuthorityVersion || !equalEpoch(receipt.ExpectedPolicyKeyEpoch, proof.ExpectedPolicyKeyEpoch) ||
		receipt.Platform != proof.Platform || receipt.DeviceIdentityCustody != proof.DeviceIdentityCustody || receipt.HomebrewPrefix != proof.HomebrewPrefix {
		return enrollmentcommitment.CompletionV2{}, invalid
	}
	return completion, nil
}
func validEnrollmentCompletion(value endpoint.ClaimCompletionResult, claimID string, proof enrollmentcommitment.Submission) bool {
	receipt := value.Receipt
	if value.ReceiptV2 != nil || value.CredentialState != endpoint.CredentialIssued && value.CredentialState != endpoint.CredentialNotReissued {
		return false
	}
	epoch, ok := positiveEpoch(receipt.ExpectedPolicyKeyEpoch)
	if !ok || receipt.DeviceAuthorityVersion <= 0 || uint64(receipt.DeviceAuthorityVersion) != proof.DeviceAuthorityVersion || !equalEpoch(epoch, proof.ExpectedPolicyKeyEpoch) || receipt.ClaimID != claimID || receipt.DeviceID != proof.DeviceID || receipt.KeyID != proof.KeyID || !canonicalid.Valid(receipt.InstanceID) || !canonicalid.Valid(receipt.ClaimID) || !canonicalid.Valid(receipt.DeviceID) || !canonicalid.Valid(receipt.KeyID) || !canonicalid.Valid(receipt.SessionID) || !validAgentText(receipt.DeviceName, deviceauthv2.DeviceAuthenticationV2DeviceNameUTF8Bytes, true) || (receipt.Placement != nil && !validAgentText(*receipt.Placement, deviceauthv2.DeviceAuthenticationV2PlacementUTF8Bytes, true)) || !orderedTimes(receipt.EnrolledAt, receipt.SessionIdleExpiresAt, receipt.SessionAbsoluteExpiresAt) {
		return false
	}
	return value.CredentialState != endpoint.CredentialIssued || canonical32(value.SessionToken)
}
func positiveEpoch(value *int64) (*uint64, bool) {
	if value == nil {
		return nil, false
	}
	if *value <= 0 || uint64(*value) > enrollmentcommitment.DeviceEnrollmentCommitmentV1MaximumSafeInteger {
		return nil, false
	}
	epoch := uint64(*value)
	return &epoch, true
}
func equalEpoch(left, right *uint64) bool {
	return (left == nil && right == nil) || (left != nil && right != nil && *left == *right)
}
func validAuthenticationCompletion(value device.AuthenticationSessionResult, proof endpoint.CompactProofSubmission) bool {
	receipt := value.Receipt
	if value.CredentialState != endpoint.CredentialIssued && value.CredentialState != endpoint.CredentialNotReissued {
		return false
	}
	if receipt.DeviceID != proof.DeviceID || receipt.KeyID != proof.KeyID || receipt.ChallengeID != proof.ChallengeID || !canonicalid.Valid(receipt.InstanceID) || !canonicalid.Valid(receipt.DeviceID) || !canonicalid.Valid(receipt.KeyID) || !canonicalid.Valid(receipt.ChallengeID) || !canonicalid.Valid(receipt.SessionID) || !orderedTimes(receipt.IssuedAt, receipt.IdleExpiresAt, receipt.AbsoluteExpiresAt) {
		return false
	}
	return value.CredentialState != endpoint.CredentialIssued || canonical32(value.SessionToken)
}
func validAgentText(value string, maximum uint64, required bool) bool {
	if !utf8.ValidString(value) || uint64(len(value)) > maximum || (required && value == "") {
		return false
	}
	for _, character := range value {
		if character <= 0x1f || (character >= 0x7f && character <= 0x9f) {
			return false
		}
	}
	return true
}
func orderedTimes(first, second, third time.Time) bool {
	return lifetime(first, second, time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds)*time.Second) && lifetime(first, third, time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds)*time.Second)
}
func lifetime(issued, expires time.Time, duration time.Duration) bool {
	return !issued.IsZero() && expires.Sub(issued) == duration
}
func agentSchemaFailure(writer http.ResponseWriter) {
	writeFailure(writer, FailureSet{Schema: errInvalidRequest})
}
func agentAuthenticationFailure(writer http.ResponseWriter) {
	writeFailure(writer, FailureSet{Authentication: errors.New("agent credentials unavailable")})
}
func writeClaimCreationFailure(writer http.ResponseWriter, err error) {
	writeFailure(writer, FailureSet{Dependency: err})
}
func writeCredentialedEnrollmentFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, endpoint.ErrClaimCompletionActiveNameConflict):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{
			"error":     "enrollment-blocked",
			"reason":    "active-name-conflict",
			"cause":     "An active endpoint already uses the requested name.",
			"retryable": true,
		})
	case errors.Is(err, endpoint.ErrClaimCompletionConflict), errors.Is(err, device.ErrDeviceAuthenticationConflict):
		writeFailure(writer, FailureSet{State: err})
	case errors.Is(err, endpoint.ErrClaimUnavailable):
		writeFailure(writer, FailureSet{Authentication: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
func writeDeviceAuthenticationFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, device.ErrDeviceAuthenticationConflict):
		writeFailure(writer, FailureSet{State: err})
	case errors.Is(err, device.ErrDeviceAdmissionExceeded):
		writeFailure(writer, FailureSet{Budget: err})
	case errors.Is(err, device.ErrDeviceAuthenticationUnavailable):
		writeFailure(writer, FailureSet{Authentication: err})
	case errors.Is(err, device.ErrReaderPairRequired):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{
			"error":     "reader-pair-required",
			"cause":     "This reader needs an enrolment pair that an administrator has confirmed.",
			"retryable": false,
		})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

func writePreauthorizedAgentFailure(writer http.ResponseWriter, err error) {
	status, body := preauthorizedAgentStatus(err)
	writePreauthorizedJSON(writer, status, body)
}

func preauthorizedAgentStatus(err error) (int, any) {
	if errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		return http.StatusForbidden, map[string]any{"messageType": "preauthorized-claim-refused", "protocolVersion": deviceauthv2.DeviceAuthenticationV2ProtocolVersion, "reason": "authorization-refused"}
	}
	// Every other failure uses one opaque dependency class. Agents match this
	// error text, so it keeps its original name.
	return http.StatusServiceUnavailable, map[string]any{"error": "enrollment-reconciliation-unavailable"}
}

func writePreauthorizedJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Cache-Control", "no-store")
	writeJSON(writer, status, value)
}
func writeNoStoreEmpty(writer http.ResponseWriter, status int) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(status)
}
func hasHeader(request *http.Request, name string) bool { return len(request.Header.Values(name)) != 0 }
