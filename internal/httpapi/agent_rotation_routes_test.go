package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/devicelifecycle"
)

func TestAgentRotationChallengesUseStrictLifecycleIngressAndBearerDigest(t *testing.T) {
	t.Parallel()
	token := bytes.Repeat([]byte{0x41}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	wantDigest := sha256.Sum256(token)
	called := false
	router := chi.NewRouter()
	if err := MountAgentRotationRoutes(router, AgentRotationRoutesConfig{Service: agentRotationServiceStub{issue: func(_ context.Context, request device.RotationChallengeRequest) (device.RotationChallenges, error) {
		called = true
		if !bytes.Equal(request.SessionTokenDigest, wantDigest[:]) || request.ProposedPublicKey != lifecycleProposedPublicKey || len(request.UnsignedBody) == 0 {
			t.Fatalf("challenge request = %#v", request)
		}
		return lifecycleChallengePair(), nil
	}}}); err != nil {
		t.Fatal(err)
	}
	body := `{"messageType":"device-key-rotation-initiation","protocolVersion":1,"proposedPublicKey":"` + lifecycleProposedPublicKey + `"}`
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/device-key-rotation/challenges", bytes.NewBufferString(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !called || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response=%d called=%t body=%s", response.Code, called, response.Body.String())
	}
	var value map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
		t.Fatal(err)
	}
	if value["messageType"] != "device-key-rotation-challenges" || value["protocolVersion"] != float64(devicelifecycle.DeviceLifecycleV1ProtocolVersion) {
		t.Fatalf("response = %#v", value)
	}
}

func TestAgentRotationCompletionIssuesOnceAndOmitsSessionOnReplay(t *testing.T) {
	t.Parallel()
	for _, state := range []endpoint.CredentialState{endpoint.CredentialIssued, endpoint.CredentialNotReissued} {
		state := state
		t.Run(string(state), func(t *testing.T) {
			t.Parallel()
			token := bytes.Repeat([]byte{0x42}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
			wantTerminalDigest := device.RotationTerminalReplayDigest(token)
			pair := lifecycleChallengePair()
			router := chi.NewRouter()
			if err := MountAgentRotationRoutes(router, AgentRotationRoutesConfig{Service: agentRotationServiceStub{complete: func(_ context.Context, request device.RotationCompletionRequest) (device.RotationResult, error) {
				if request.OperationID != pair.Authorize.OperationID || !bytes.Equal(request.TerminalReplayDigest, wantTerminalDigest) || len(request.IdempotencyDigest) == 0 || request.AuthorizeProof.ProofKind != "device-key-rotation-authorize" || request.PossessionProof.ProofKind != "device-key-rotation-possession" {
					t.Fatalf("completion request = %#v", request)
				}
				return lifecycleRotationResult(state), nil
			}}}); err != nil {
				t.Fatal(err)
			}
			body := `{"messageType":"device-key-rotation-completion","protocolVersion":1,"authorizeProof":{"proofKind":"device-key-rotation-authorize","challengeId":"00112233-4455-6677-8899-aabbccddeeff","signature":"bpmql96idjHSbThPAFL1_PevVuBKsWM4DkAVQFKG4SgNOpjWSTi3zR7X2vDWsi-fMl3abjTiXtDiP1HUCt9B6Q"},"possessionProof":{"proofKind":"device-key-rotation-possession","challengeId":"10213243-5465-7687-98a9-bacbdcedfe0f","signature":"f7yoI8PWeLOfUw5mhxRcG2mddf6C_aw-1SoUi27qiVoaEqUDTnQ8vdOsi6yyL8leZ20waQPELuC0B2QE32rXCQ"}}`
			request := httptest.NewRequest(http.MethodPost, "/agent/v1/device-key-rotation/complete", bytes.NewBufferString(body))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
			request.Header.Set("Idempotency-Key", "rotation-key-00001")
			request.Header.Set("BrewMDM-Lifecycle-Operation-Id", pair.Authorize.OperationID)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			var value map[string]json.RawMessage
			if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
				t.Fatalf("decode response %d %q: %v", response.Code, response.Body.String(), err)
			}
			_, hasSession := value["session"]
			if response.Code != http.StatusOK || hasSession != (state == endpoint.CredentialIssued) || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("response=%d state=%s session=%t body=%s", response.Code, state, hasSession, response.Body.String())
			}
		})
	}
}

func TestAgentRotationCompletionValidatesRequiredHeadersBeforeBearer(t *testing.T) {
	t.Parallel()
	called := false
	router := chi.NewRouter()
	if err := MountAgentRotationRoutes(router, AgentRotationRoutesConfig{Service: agentRotationServiceStub{complete: func(context.Context, device.RotationCompletionRequest) (device.RotationResult, error) {
		called = true
		return device.RotationResult{}, nil
	}}}); err != nil {
		t.Fatal(err)
	}
	body := `{"messageType":"device-key-rotation-completion","protocolVersion":1,"authorizeProof":{"proofKind":"device-key-rotation-authorize","challengeId":"00112233-4455-6677-8899-aabbccddeeff","signature":"bpmql96idjHSbThPAFL1_PevVuBKsWM4DkAVQFKG4SgNOpjWSTi3zR7X2vDWsi-fMl3abjTiXtDiP1HUCt9B6Q"},"possessionProof":{"proofKind":"device-key-rotation-possession","challengeId":"10213243-5465-7687-98a9-bacbdcedfe0f","signature":"f7yoI8PWeLOfUw5mhxRcG2mddf6C_aw-1SoUi27qiVoaEqUDTnQ8vdOsi6yyL8leZ20waQPELuC0B2QE32rXCQ"}}`
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/device-key-rotation/complete", bytes.NewBufferString(body))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || called {
		t.Fatalf("response=%d called=%t body=%s", response.Code, called, response.Body.String())
	}
}

type agentRotationServiceStub struct {
	issue    func(context.Context, device.RotationChallengeRequest) (device.RotationChallenges, error)
	complete func(context.Context, device.RotationCompletionRequest) (device.RotationResult, error)
}

func (stub agentRotationServiceStub) IssueChallenges(ctx context.Context, request device.RotationChallengeRequest) (device.RotationChallenges, error) {
	return stub.issue(ctx, request)
}
func (stub agentRotationServiceStub) Complete(ctx context.Context, request device.RotationCompletionRequest) (device.RotationResult, error) {
	return stub.complete(ctx, request)
}

const lifecycleProposedPublicKey = "BHzyexiNA09-ilI4AwS1GsPAiWnid_IbNaYLSPxHZpl4B3dVENuO0EApPZrGn3Qw27p9reY86YIpngS3nSJ4c9E"

func lifecycleChallengePair() device.RotationChallenges {
	base := devicelifecycle.SignedEnvelope{ProtocolVersion: byte(devicelifecycle.DeviceLifecycleV1ProtocolVersion), OperationID: "11111111-2222-3333-4444-555555555555", DeviceID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", CurrentKeyID: "12345678-1234-5678-9abc-def012345678", NewKeyID: "87654321-4321-8765-cba9-876543210fed", ExpectedAuthorityVersion: 7, ExpectedGeneration: 3, ProposedKeyFingerprint: "qfMA61lg6JEzr3NiARoeJvDi6i423EAqBK9sGSuJGow", Method: "POST", RegisteredRoute: "/agent/v1/device-key-rotation/complete", IssuedAt: 1785753600, ExpiresAt: 1785753900, BodyDigest: "y8yvQ6PvTNW7es_RwXG4nKAVgRXyLBPEBH_LNVb02-c"}
	authorize := base
	authorize.ProofKind, authorize.Challenge, authorize.ChallengeID = "device-key-rotation-authorize", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "00112233-4455-6677-8899-aabbccddeeff"
	possession := base
	possession.ProofKind, possession.Challenge, possession.ChallengeID = "device-key-rotation-possession", "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8", "10213243-5465-7687-98a9-bacbdcedfe0f"
	return device.RotationChallenges{Authorize: authorize, Possession: possession}
}

func lifecycleRotationResult(state endpoint.CredentialState) device.RotationResult {
	committed := time.Unix(1785753910, 0).UTC()
	result := device.RotationResult{CredentialState: state, Receipt: device.RotationReceipt{SchemaVersion: devicelifecycle.DeviceLifecycleV1ProtocolVersion, DeviceID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", OldKeyID: "12345678-1234-5678-9abc-def012345678", NewKeyID: "87654321-4321-8765-cba9-876543210fed", Generation: 4, AuthorityVersion: 8, CommittedAt: committed, PublicState: "active"}}
	if state == endpoint.CredentialIssued {
		result.SessionToken = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x43}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes)))
		result.SessionIssuedAt = committed
		result.SessionIdleExpiresAt = committed.Add(time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds) * time.Second)
		result.SessionAbsoluteExpiresAt = committed.Add(time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds) * time.Second)
	}
	return result
}
