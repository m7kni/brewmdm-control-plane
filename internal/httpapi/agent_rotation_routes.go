package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/devicelifecycle"
)

type AgentRotationService interface {
	IssueChallenges(context.Context, device.RotationChallengeRequest) (device.RotationChallenges, error)
	Complete(context.Context, device.RotationCompletionRequest) (device.RotationResult, error)
}

type AgentRotationRoutesConfig struct {
	Service AgentRotationService
}

func MountAgentRotationRoutes(router chi.Router, config AgentRotationRoutesConfig) error {
	if router == nil || config.Service == nil {
		return errors.New("complete agent rotation route dependencies are required")
	}
	routes := agentRotationRoutes{service: config.Service}
	router.Post("/agent/v1/device-key-rotation/challenges", routes.challenges)
	router.Post("/agent/v1/device-key-rotation/complete", routes.complete)
	return nil
}

type agentRotationRoutes struct {
	service AgentRotationService
}

func (routes agentRotationRoutes) challenges(writer http.ResponseWriter, request *http.Request) {
	raw, ok := readAgentBody(writer, request, int64(devicelifecycle.DeviceLifecycleV1RotationIngressBytes))
	if !ok {
		return
	}
	initiation, err := devicelifecycle.DecodeDeviceKeyRotationInitiationV1(raw)
	if err != nil {
		agentSchemaFailure(writer)
		return
	}
	sessionDigest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	result, err := routes.service.IssueChallenges(request.Context(), device.RotationChallengeRequest{SessionTokenDigest: sessionDigest, ProposedPublicKey: initiation.ProposedPublicKey, UnsignedBody: raw})
	if err != nil {
		writeAgentRotationFailure(writer, err)
		return
	}
	if devicelifecycle.ValidateRotationChallengePair(result.Authorize, result.Possession) != nil {
		writeAgentRotationFailure(writer, device.ErrDeviceRotationUnavailable)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{
		"messageType":     "device-key-rotation-challenges",
		"protocolVersion": devicelifecycle.DeviceLifecycleV1ProtocolVersion,
		"authorizeProof":  lifecycleChallengeResponse(result.Authorize),
		"possessionProof": lifecycleChallengeResponse(result.Possession),
	})
}

func (routes agentRotationRoutes) complete(writer http.ResponseWriter, request *http.Request) {
	raw, ok := readAgentBody(writer, request, int64(devicelifecycle.DeviceLifecycleV1RotationIngressBytes))
	if !ok {
		return
	}
	completion, err := devicelifecycle.DecodeDeviceKeyRotationCompletionV1(raw)
	if err != nil {
		agentSchemaFailure(writer)
		return
	}
	idempotencyKey, idempotencyOK := exactNonEmptyVisibleHeader(request, "Idempotency-Key")
	operationID, operationOK := exactNonEmptyVisibleHeader(request, "BrewMDM-Lifecycle-Operation-Id")
	if !idempotencyOK || !validAgentIdempotencyKey(idempotencyKey) || !operationOK || !canonicalid.Valid(operationID) {
		agentSchemaFailure(writer)
		return
	}
	sessionDigest, terminalReplayDigest, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	idempotencyDigest := sha256.Sum256([]byte("brewmdm.device-key-rotation.idempotency/v1\x00" + idempotencyKey))
	result, err := routes.service.Complete(request.Context(), device.RotationCompletionRequest{
		SessionTokenDigest:   sessionDigest,
		TerminalReplayDigest: terminalReplayDigest,
		OperationID:          operationID,
		IdempotencyDigest:    endpoint.IdempotencyDigest(idempotencyDigest[:]),
		UnsignedBody:         raw,
		AuthorizeProof:       completion.AuthorizeProof,
		PossessionProof:      completion.PossessionProof,
	})
	if err != nil {
		writeAgentRotationFailure(writer, err)
		return
	}
	if !validAgentRotationResult(result) {
		writeAgentRotationFailure(writer, device.ErrDeviceRotationUnavailable)
		return
	}
	value := map[string]any{
		"messageType":     "device-key-rotation-result",
		"protocolVersion": devicelifecycle.DeviceLifecycleV1ProtocolVersion,
		"credentialState": result.CredentialState,
		"receipt": map[string]any{
			"schemaVersion": result.Receipt.SchemaVersion,
			"deviceId":      result.Receipt.DeviceID, "oldKeyId": result.Receipt.OldKeyID, "newKeyId": result.Receipt.NewKeyID,
			"generation": result.Receipt.Generation, "authorityVersion": result.Receipt.AuthorityVersion,
			"committedAt": result.Receipt.CommittedAt.UTC().Unix(), "publicState": result.Receipt.PublicState,
		},
	}
	if result.CredentialState == endpoint.CredentialIssued {
		value["session"] = map[string]any{
			"messageType": "device-session", "protocolVersion": devicelifecycle.DeviceLifecycleV1ProtocolVersion,
			"authorizationScheme": "Bearer", "sessionToken": result.SessionToken,
			"issuedAt": result.SessionIssuedAt.UTC().Unix(), "idleExpiresAt": result.SessionIdleExpiresAt.UTC().Unix(), "expiresAt": result.SessionAbsoluteExpiresAt.UTC().Unix(),
		}
	}
	writeNoStoreJSON(writer, http.StatusOK, value)
}

func agentBearerDigests(request *http.Request) ([]byte, []byte, bool) {
	value, ok := exactSingletonHeaderValue(request, "Authorization")
	const prefix = "Bearer "
	if !ok || !strings.HasPrefix(value, prefix) || len(value) == len(prefix) {
		return nil, nil, false
	}
	token, err := base64.RawURLEncoding.DecodeString(value[len(prefix):])
	if err != nil || uint64(len(token)) != deviceauthv2.DeviceAuthenticationV2CredentialBytes || base64.RawURLEncoding.EncodeToString(token) != value[len(prefix):] {
		return nil, nil, false
	}
	digest := sha256.Sum256(token)
	return digest[:], device.RotationTerminalReplayDigest(token), true
}

func lifecycleChallengeResponse(value devicelifecycle.SignedEnvelope) map[string]any {
	return map[string]any{
		"messageType": "proof-challenge", "protocolVersion": value.ProtocolVersion,
		"proofKind": value.ProofKind, "challenge": value.Challenge, "challengeId": value.ChallengeID,
		"operationId": value.OperationID, "deviceId": value.DeviceID, "currentKeyId": value.CurrentKeyID, "newKeyId": value.NewKeyID,
		"expectedAuthorityVersion": value.ExpectedAuthorityVersion, "expectedGeneration": value.ExpectedGeneration,
		"proposedKeyFingerprint": value.ProposedKeyFingerprint, "method": value.Method, "registeredRoute": value.RegisteredRoute,
		"issuedAt": value.IssuedAt, "expiresAt": value.ExpiresAt, "bodyDigest": value.BodyDigest,
	}
}

func validAgentRotationResult(value device.RotationResult) bool {
	receipt := value.Receipt
	if value.CredentialState != endpoint.CredentialIssued && value.CredentialState != endpoint.CredentialNotReissued {
		return false
	}
	if receipt.SchemaVersion != devicelifecycle.DeviceLifecycleV1ProtocolVersion || !canonicalid.Valid(receipt.DeviceID) || !canonicalid.Valid(receipt.OldKeyID) || !canonicalid.Valid(receipt.NewKeyID) || receipt.OldKeyID == receipt.NewKeyID || receipt.Generation <= 0 || receipt.AuthorityVersion <= 0 || receipt.CommittedAt.IsZero() || receipt.PublicState != "active" {
		return false
	}
	if value.CredentialState == endpoint.CredentialNotReissued {
		return true
	}
	return canonical32(value.SessionToken) && orderedTimes(value.SessionIssuedAt, value.SessionIdleExpiresAt, value.SessionAbsoluteExpiresAt)
}

func writeAgentRotationFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, device.ErrDeviceRotationUnauthorized):
		writeFailure(writer, FailureSet{Authentication: err})
	case errors.Is(err, device.ErrDeviceRotationConflict):
		writeFailure(writer, FailureSet{State: err})
	case errors.Is(err, device.ErrDeviceAdmissionExceeded):
		writeFailure(writer, FailureSet{Budget: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
