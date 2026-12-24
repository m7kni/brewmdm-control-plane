package httpapi

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
)

func TestAgentRoutesCreateClaimDispatchesOnlyValidV2Initiation(t *testing.T) {
	t.Parallel()
	called := false
	router := chi.NewRouter()
	err := MountAgentRoutes(router, agentRouteConfig(agentClaimsStub{
		initiate: func(_ context.Context, input endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
			called = true
			if input.ProposedName != "Test Mac" || input.EndpointUpdateVariant != updatevariant.Test {
				t.Fatalf("claim input = %#v", input)
			}
			return endpoint.ClaimInitiationResult{InstanceID: agentInstanceID, ClaimID: agentClaimID, DeviceID: agentDeviceID, KeyID: agentKeyID, ChallengeID: agentChallengeID, ClaimSecret: agentSecret, LocatorCode: "0123ABCD", Challenge: agentChallenge, BodyDigest: bytes.Repeat([]byte{1}, 32), IssuedAt: agentTime, ClaimExpiresAt: agentTime.Add(10 * time.Minute), ChallengeExpiresAt: agentTime.Add(5 * time.Minute)}, nil
		},
	}))
	if err != nil {
		t.Fatalf("MountAgentRoutes() error = %v", err)
	}

	request := httptest.NewRequest(http.MethodPost, "/agent/v1/enrollment/claims", bytes.NewBufferString(agentInitiationBody()))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || !called || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response = %d called=%t cache=%q", response.Code, called, response.Header().Get("Cache-Control"))
	}
	decoded, err := deviceauthv2.DecodeDeviceEnrollmentTransportV2(response.Body.Bytes())
	if err != nil || decoded["instanceId"] != agentInstanceID {
		t.Fatalf("created=%v err=%v", decoded, err)
	}
}

func TestAgentRoutesRejectsInvalidTransportBeforeClaimService(t *testing.T) {
	t.Parallel()
	called := false
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
		called = true
		return endpoint.ClaimInitiationResult{}, nil
	}})); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/enrollment/claims", bytes.NewBufferString(`{"messageType":"interactive-claim-initiation","protocolVersion":2,"proposedDeviceName":"Test Mac","proposedPlacement":null,"publicKey":"not-a-key","endpointUpdateVariant":"test","extra":true}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || called || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response=%d called=%t cache=%q", response.Code, called, response.Header().Get("Cache-Control"))
	}
}

func TestAgentRoutesRejectsMissingOrUnknownEndpointUpdateVariantBeforeClaimService(t *testing.T) {
	t.Parallel()
	for _, variantField := range []string{"", `,"endpointUpdateVariant":"future"`} {
		t.Run(variantField, func(t *testing.T) {
			called := false
			router := chi.NewRouter()
			if err := MountAgentRoutes(router, agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
				called = true
				return endpoint.ClaimInitiationResult{}, nil
			}})); err != nil {
				t.Fatal(err)
			}
			body := strings.TrimSuffix(agentInitiationBody(), `,"endpointUpdateVariant":"test"}`) + variantField + `}`
			request := httptest.NewRequest(http.MethodPost, "/agent/v1/enrollment/claims", bytes.NewBufferString(body))
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || called {
				t.Fatalf("body=%s response=%d called=%t", body, response.Code, called)
			}
		})
	}
}

func TestAgentRoutesSplitEnrollmentCompletionByIdempotencyKey(t *testing.T) {
	t.Parallel()
	called := false
	config := agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
		return endpoint.ClaimInitiationResult{}, nil
	}})
	config.Preapproval = agentPreapprovalFunc(func(_ context.Context, request endpoint.ClaimProofRequest, verifier endpoint.ProofVerifier) error {
		called = true
		if request.ClaimID != agentClaimID || verifier == nil {
			t.Fatalf("preapproval request=%#v verifier=%T", request, verifier)
		}
		return nil
	})
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, agentClaimRequest(agentProofSubmissionBody()))
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 || !called || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response=%d body=%q called=%t cache=%q", response.Code, response.Body.String(), called, response.Header().Get("Cache-Control"))
	}
}

func TestAgentRoutesExactSessionReplayOmitsBearer(t *testing.T) {
	t.Parallel()
	config := agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
		return endpoint.ClaimInitiationResult{}, nil
	}})
	config.AuthenticationSessions = agentAuthenticationSessionFunc(func(_ context.Context, request device.AuthenticationSessionRequest, verifier endpoint.ProofVerifier) (device.AuthenticationSessionResult, error) {
		if request.DeviceID != agentDeviceID || verifier == nil {
			t.Fatalf("session request=%#v verifier=%T", request, verifier)
		}
		return device.AuthenticationSessionResult{CredentialState: endpoint.CredentialNotReissued, SessionToken: "must-not-appear", Receipt: device.AuthenticationSessionReceipt{InstanceID: agentInstanceID, DeviceID: agentDeviceID, KeyID: agentKeyID, ChallengeID: agentChallengeID, SessionID: "60000000-0000-4000-8000-000000000001", IssuedAt: agentTime, IdleExpiresAt: agentTime.Add(5 * time.Minute), AbsoluteExpiresAt: agentTime.Add(15 * time.Minute)}}, nil
	})
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/authentication/session", bytes.NewBufferString(agentProofSubmissionBody()))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", "replay-key-00001")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	var value map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || value["credentialState"] != string(endpoint.CredentialNotReissued) || value["session"] != nil || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response=%d value=%#v cache=%q", response.Code, value, response.Header().Get("Cache-Control"))
	}
}

func TestAgentRoutesChallengesDispatchAndReturnProtocolMessages(t *testing.T) {
	t.Parallel()
	config := agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
		return endpoint.ClaimInitiationResult{}, nil
	}})
	config.Challenges = agentChallengeFunc(func(_ context.Context, request endpoint.ClaimConsumptionChallengeRequest) (endpoint.ClaimConsumptionChallenge, error) {
		if request.ClaimID != agentClaimID || string(request.UnsignedBody) != agentPlatformPrefixProposalBody() {
			t.Fatalf("challenge request=%#v", request)
		}
		epoch := int64(7)
		return endpoint.ClaimConsumptionChallenge{ClaimID: agentClaimID, InstanceID: agentInstanceID, DeviceID: agentDeviceID, KeyID: agentKeyID, ChallengeID: agentChallengeID, Challenge: agentChallenge, BodyDigest: bytes.Repeat([]byte{2}, 32), Platform: "macos", HomebrewPrefix: "/opt/homebrew", DeviceAuthorityVersion: 3, ExpectedPolicyKeyEpoch: &epoch, IssuedAt: agentTime, ExpiresAt: agentTime.Add(5 * time.Minute)}, nil
	})
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	request := agentClaimRequest(agentPlatformPrefixProposalBody())
	request.URL.Path = "/agent/v1/enrollment/challenges"
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response=%d cache=%q", response.Code, response.Header().Get("Cache-Control"))
	}
	decoded, err := enrollmentcommitment.DecodeChallengeTransport(response.Body.Bytes())
	if err != nil {
		t.Fatalf("decode challenge: %v", err)
	}
	if decoded.ProofKind != enrollmentcommitment.DeviceEnrollmentCommitmentV1ProofKind || decoded.InstanceID != agentInstanceID || decoded.DeviceID != agentDeviceID || decoded.KeyID != agentKeyID || decoded.ChallengeID != agentChallengeID || decoded.Platform != "macos" || decoded.HomebrewPrefix != "/opt/homebrew" || decoded.DeviceAuthorityVersion != 3 || decoded.ExpectedPolicyKeyEpoch == nil || *decoded.ExpectedPolicyKeyEpoch != 7 {
		t.Fatalf("challenge=%#v", decoded)
	}
}

func TestAgentRoutesRejectChallengeWithoutPolicyEpoch(t *testing.T) {
	t.Parallel()
	config := agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
		return endpoint.ClaimInitiationResult{}, nil
	}})
	config.Challenges = agentChallengeFunc(func(context.Context, endpoint.ClaimConsumptionChallengeRequest) (endpoint.ClaimConsumptionChallenge, error) {
		return endpoint.ClaimConsumptionChallenge{ClaimID: agentClaimID, InstanceID: agentInstanceID, DeviceID: agentDeviceID, KeyID: agentKeyID, ChallengeID: agentChallengeID, Challenge: agentChallenge, BodyDigest: bytes.Repeat([]byte{2}, 32), DeviceAuthorityVersion: 3, IssuedAt: agentTime, ExpiresAt: agentTime.Add(5 * time.Minute)}, nil
	})
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	request := agentClaimRequest(agentPlatformPrefixProposalBody())
	request.URL.Path = "/agent/v1/enrollment/challenges"
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code == http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || strings.Contains(response.Body.String(), agentChallenge) {
		t.Fatalf("nil-epoch challenge response=%d body=%q", response.Code, response.Body.String())
	}
}

func TestAgentRoutesRejectInvalidPlatformPrefixProposalBeforeChallengeService(t *testing.T) {
	t.Parallel()
	called := false
	config := agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
		return endpoint.ClaimInitiationResult{}, nil
	}})
	config.Challenges = agentChallengeFunc(func(context.Context, endpoint.ClaimConsumptionChallengeRequest) (endpoint.ClaimConsumptionChallenge, error) {
		called = true
		return endpoint.ClaimConsumptionChallenge{}, nil
	})
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	request := agentClaimRequest(`{"platform":"macos"}`)
	request.URL.Path = "/agent/v1/enrollment/challenges"
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || called || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response=%d called=%t cache=%q", response.Code, called, response.Header().Get("Cache-Control"))
	}
}

func TestAgentRoutesRejectLinuxProposalBeforeChallengeService(t *testing.T) {
	t.Parallel()
	called := false
	config := agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
		return endpoint.ClaimInitiationResult{}, nil
	}})
	config.Challenges = agentChallengeFunc(func(context.Context, endpoint.ClaimConsumptionChallengeRequest) (endpoint.ClaimConsumptionChallenge, error) {
		called = true
		return endpoint.ClaimConsumptionChallenge{}, nil
	})
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	request := agentClaimRequest(`{"homebrewPrefix":"/home/linuxbrew/.linuxbrew","platform":"linux"}`)
	request.URL.Path = "/agent/v1/enrollment/challenges"
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || called || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response=%d called=%t cache=%q", response.Code, called, response.Header().Get("Cache-Control"))
	}
}

func TestAgentRoutesAuthenticationChallengeDispatchesClosedBody(t *testing.T) {
	t.Parallel()
	config := agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
		return endpoint.ClaimInitiationResult{}, nil
	}})
	config.AuthenticationChallenges = agentAuthenticationChallengeFunc(func(_ context.Context, request device.AuthenticationChallengeRequest) (device.AuthenticationChallenge, error) {
		candidate, err := deviceauthv2.DecodeReaderCapabilityCandidateV1(request.UnsignedBody)
		if err != nil || candidate.DeviceID != agentDeviceID || candidate.KeyID != agentKeyID || len(candidate.ReaderCapabilities) != 0 {
			t.Fatalf("request=%#v candidate=%#v err=%v", request, candidate, err)
		}
		return device.AuthenticationChallenge{InstanceID: agentInstanceID, DeviceID: agentDeviceID, KeyID: agentKeyID, ChallengeID: agentChallengeID, Challenge: agentChallenge, BodyDigest: bytes.Repeat([]byte{2}, 32), IssuedAt: agentTime, ExpiresAt: agentTime.Add(5 * time.Minute)}, nil
	})
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/authentication/challenges", bytes.NewBufferString(`{"deviceId":"`+agentDeviceID+`","keyId":"`+agentKeyID+`"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response=%d", response.Code)
	}
	decoded, err := deviceauthv2.DecodeDeviceAuthenticationTransportV2(response.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if decoded["proofKind"] != "device-session" || decoded["instanceId"] != agentInstanceID || decoded["deviceId"] != agentDeviceID || decoded["keyId"] != agentKeyID || decoded["challengeId"] != agentChallengeID {
		t.Fatalf("challenge=%#v", decoded)
	}
}

func TestAgentRoutesFinalEnrollmentIssuedAndReplayResponses(t *testing.T) {
	t.Parallel()
	for _, state := range []endpoint.CredentialState{endpoint.CredentialIssued, endpoint.CredentialNotReissued} {
		t.Run(string(state), func(t *testing.T) {
			config := agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
				return endpoint.ClaimInitiationResult{}, nil
			}})
			config.Completer = agentCompleterFunc(func(_ context.Context, request endpoint.ClaimCompletionRequest, verifier endpoint.EnrollmentCommitmentVerifier) (endpoint.ClaimCompletionResult, error) {
				if request.ClaimID != agentClaimID || verifier == nil {
					t.Fatalf("request=%#v verifier=%T", request, verifier)
				}
				placement := "lab"
				epoch := int64(7)
				return endpoint.ClaimCompletionResult{CredentialState: state, SessionToken: agentSecret, Receipt: endpoint.EnrollmentReceipt{InstanceID: agentInstanceID, ClaimID: agentClaimID, DeviceID: agentDeviceID, KeyID: agentKeyID, SessionID: "60000000-0000-4000-8000-000000000001", DeviceName: "Test Mac", Placement: &placement, DeviceAuthorityVersion: 3, ExpectedPolicyKeyEpoch: &epoch, EnrolledAt: agentTime, SessionIdleExpiresAt: agentTime.Add(5 * time.Minute), SessionAbsoluteExpiresAt: agentTime.Add(15 * time.Minute)}}, nil
			})
			router := chi.NewRouter()
			if err := MountAgentRoutes(router, config); err != nil {
				t.Fatal(err)
			}
			request := agentClaimRequest(agentEnrollmentCommitmentSubmissionBody())
			request.Header.Set("Idempotency-Key", "enrollment-key-01")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			var value map[string]json.RawMessage
			if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
				t.Fatal(err)
			}
			if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || len(value["receipt"]) == 0 {
				t.Fatalf("response=%d value=%s", response.Code, response.Body.String())
			}
			assertAgentJSONKeys(t, value, map[bool][]string{true: {"credentialState", "receipt", "session"}, false: {"credentialState", "receipt"}}[state == endpoint.CredentialIssued])
			var receipt map[string]any
			if err := json.Unmarshal(value["receipt"], &receipt); err != nil {
				t.Fatal(err)
			}
			assertAgentJSONKeysAny(t, receipt, []string{"instanceId", "claimId", "deviceId", "keyId", "sessionId", "deviceName", "placement", "deviceAuthorityVersion", "expectedPolicyKeyEpoch", "enrolledAt", "sessionIdleExpiresAt", "sessionAbsoluteExpiresAt"})
			if value["credentialState"] == nil || receipt["instanceId"] != agentInstanceID || receipt["claimId"] != agentClaimID || receipt["deviceId"] != agentDeviceID || receipt["keyId"] != agentKeyID || receipt["deviceName"] != "Test Mac" || receipt["placement"] != "lab" || receipt["deviceAuthorityVersion"] != float64(3) || receipt["expectedPolicyKeyEpoch"] != float64(7) {
				t.Fatalf("value=%s", response.Body.String())
			}
			_, hasSession := value["session"]
			if state == endpoint.CredentialIssued {
				if !hasSession {
					t.Fatal("issued response omitted session")
				}
				var session map[string]any
				if err := json.Unmarshal(value["session"], &session); err != nil {
					t.Fatal(err)
				}
				raw, _ := json.Marshal(session)
				if _, err := deviceauthv2.DecodeDeviceAuthenticationTransportV2(raw); err != nil {
					t.Fatal(err)
				}
			} else if hasSession {
				t.Fatalf("replay exposed session: %s", response.Body.String())
			}
		})
	}
}

func TestAgentRoutesRejectCompletionWithoutPolicyEpoch(t *testing.T) {
	t.Parallel()
	config := agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
		return endpoint.ClaimInitiationResult{}, nil
	}})
	config.Completer = agentCompleterFunc(func(context.Context, endpoint.ClaimCompletionRequest, endpoint.EnrollmentCommitmentVerifier) (endpoint.ClaimCompletionResult, error) {
		return endpoint.ClaimCompletionResult{CredentialState: endpoint.CredentialIssued, SessionToken: agentSecret, Receipt: endpoint.EnrollmentReceipt{InstanceID: agentInstanceID, ClaimID: agentClaimID, DeviceID: agentDeviceID, KeyID: agentKeyID, SessionID: "60000000-0000-4000-8000-000000000001", DeviceName: "Test Mac", DeviceAuthorityVersion: 3, EnrolledAt: agentTime, SessionIdleExpiresAt: agentTime.Add(5 * time.Minute), SessionAbsoluteExpiresAt: agentTime.Add(15 * time.Minute)}}, nil
	})
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	request := agentClaimRequest(agentEnrollmentCommitmentSubmissionBody())
	request.Header.Set("Idempotency-Key", "enrollment-nil-epoch")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code == http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || strings.Contains(response.Body.String(), agentSecret) {
		t.Fatalf("nil-epoch completion response=%d body=%q", response.Code, response.Body.String())
	}
}

func TestAgentRoutesAuthenticationSessionIssuedResponse(t *testing.T) {
	t.Parallel()
	config := agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
		return endpoint.ClaimInitiationResult{}, nil
	}})
	config.AuthenticationSessions = agentAuthenticationSessionFunc(func(_ context.Context, request device.AuthenticationSessionRequest, verifier endpoint.ProofVerifier) (device.AuthenticationSessionResult, error) {
		if request.DeviceID != agentDeviceID || request.KeyID != agentKeyID || request.ChallengeID != agentChallengeID || verifier == nil {
			t.Fatalf("request=%#v verifier=%T", request, verifier)
		}
		return device.AuthenticationSessionResult{CredentialState: endpoint.CredentialIssued, SessionToken: agentSecret, Receipt: device.AuthenticationSessionReceipt{InstanceID: agentInstanceID, DeviceID: agentDeviceID, KeyID: agentKeyID, ChallengeID: agentChallengeID, SessionID: "60000000-0000-4000-8000-000000000001", IssuedAt: agentTime, IdleExpiresAt: agentTime.Add(5 * time.Minute), AbsoluteExpiresAt: agentTime.Add(15 * time.Minute)}}, nil
	})
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/authentication/session", bytes.NewBufferString(agentProofSubmissionBody()))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", "session-issued-01")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	var value map[string]json.RawMessage
	if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || len(value["session"]) == 0 || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response=%d value=%s", response.Code, response.Body.String())
	}
	assertAgentJSONKeys(t, value, []string{"credentialState", "receipt", "session"})
	var receipt map[string]any
	if err := json.Unmarshal(value["receipt"], &receipt); err != nil {
		t.Fatal(err)
	}
	assertAgentJSONKeysAny(t, receipt, []string{"instanceId", "deviceId", "keyId", "challengeId", "sessionId", "issuedAt", "idleExpiresAt", "absoluteExpiresAt"})
	if receipt["instanceId"] != agentInstanceID || receipt["deviceId"] != agentDeviceID || receipt["keyId"] != agentKeyID || receipt["challengeId"] != agentChallengeID || receipt["issuedAt"] != "2026-08-04T10:00:00.000Z" || receipt["idleExpiresAt"] != "2026-08-04T10:05:00.000Z" || receipt["absoluteExpiresAt"] != "2026-08-04T10:15:00.000Z" {
		t.Fatalf("receipt=%#v", receipt)
	}
	var session map[string]any
	if err := json.Unmarshal(value["session"], &session); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(session)
	if _, err := deviceauthv2.DecodeDeviceAuthenticationTransportV2(raw); err != nil {
		t.Fatal(err)
	}
}

func assertAgentJSONKeys(t *testing.T, value map[string]json.RawMessage, want []string) {
	t.Helper()
	if len(value) != len(want) {
		t.Fatalf("keys=%v want=%v", value, want)
	}
	for _, key := range want {
		if _, ok := value[key]; !ok {
			t.Fatalf("keys=%v missing=%s", value, key)
		}
	}
}
func assertAgentJSONKeysAny(t *testing.T, value map[string]any, want []string) {
	t.Helper()
	if len(value) != len(want) {
		t.Fatalf("keys=%v want=%v", value, want)
	}
	for _, key := range want {
		if _, ok := value[key]; !ok {
			t.Fatalf("keys=%v missing=%s", value, key)
		}
	}
}

func TestAgentRoutesMalformedDependencyOutputIsUnavailable(t *testing.T) {
	t.Parallel()
	config := agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
		return endpoint.ClaimInitiationResult{InstanceID: "not-a-uuid"}, nil
	}})
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/enrollment/claims", bytes.NewBufferString(agentInitiationBody()))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response=%d cache=%q", response.Code, response.Header().Get("Cache-Control"))
	}
}

func TestAgentRoutesRejectsNoncanonicalIdempotencyBeforeSessionService(t *testing.T) {
	t.Parallel()
	for _, key := range []string{strings.Repeat("a", 15), strings.Repeat("a", 129), strings.Repeat("a", 15) + " "} {
		t.Run(key, func(t *testing.T) {
			called := false
			config := agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
				return endpoint.ClaimInitiationResult{}, nil
			}})
			config.AuthenticationSessions = agentAuthenticationSessionFunc(func(context.Context, device.AuthenticationSessionRequest, endpoint.ProofVerifier) (device.AuthenticationSessionResult, error) {
				called = true
				return device.AuthenticationSessionResult{}, nil
			})
			router := chi.NewRouter()
			if err := MountAgentRoutes(router, config); err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, "/agent/v1/authentication/session", bytes.NewBufferString(agentProofSubmissionBody()))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Idempotency-Key", key)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || called || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("response=%d called=%t cache=%q", response.Code, called, response.Header().Get("Cache-Control"))
			}
		})
	}
}

func TestAgentRoutesEnrollmentMalformedIdempotencyPrecedesCredentials(t *testing.T) {
	t.Parallel()
	called := false
	config := agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
		return endpoint.ClaimInitiationResult{}, nil
	}})
	config.Preapproval = agentPreapprovalFunc(func(context.Context, endpoint.ClaimProofRequest, endpoint.ProofVerifier) error {
		called = true
		return nil
	})
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/enrollment/complete", bytes.NewBufferString(agentProofSubmissionBody()))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", "short")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || called || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response=%d called=%t", response.Code, called)
	}
}

func TestAgentRoutesEnrollmentBodySchemaPrecedesCredentialsInBothBranches(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		key  string
	}{
		{name: "preapproval"},
		{name: "final commitment", key: "enrollment-key-01"},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
				return endpoint.ClaimInitiationResult{}, nil
			}})
			router := chi.NewRouter()
			if err := MountAgentRoutes(router, config); err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, "/agent/v1/enrollment/complete", bytes.NewBufferString(`{"malformed":true}`))
			request.Header.Set("Content-Type", "application/json")
			if test.key != "" {
				request.Header.Set("Idempotency-Key", test.key)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("response=%d cache=%q body=%s", response.Code, response.Header().Get("Cache-Control"), response.Body.String())
			}
		})
	}
}

func TestAgentRoutesAcceptsIdempotencyBounds(t *testing.T) {
	t.Parallel()
	for _, key := range []string{strings.Repeat("a", 16), strings.Repeat("b", 128)} {
		t.Run(strconv.Itoa(len(key)), func(t *testing.T) {
			called := false
			config := agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
				return endpoint.ClaimInitiationResult{}, nil
			}})
			config.AuthenticationSessions = agentAuthenticationSessionFunc(func(context.Context, device.AuthenticationSessionRequest, endpoint.ProofVerifier) (device.AuthenticationSessionResult, error) {
				called = true
				return device.AuthenticationSessionResult{}, errors.New("dependency")
			})
			router := chi.NewRouter()
			if err := MountAgentRoutes(router, config); err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPost, "/agent/v1/authentication/session", bytes.NewBufferString(agentProofSubmissionBody()))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Idempotency-Key", key)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusServiceUnavailable || !called {
				t.Fatalf("response=%d called=%t", response.Code, called)
			}
		})
	}
}

func TestAgentRouteFailureMappingIsClosedAndNoStore(t *testing.T) {
	t.Parallel()
	for _, candidate := range []struct {
		name  string
		write func(http.ResponseWriter)
		want  int
	}{
		{"claim unavailable", func(w http.ResponseWriter) { writeCredentialedEnrollmentFailure(w, endpoint.ErrClaimUnavailable) }, http.StatusUnauthorized},
		{"completion conflict", func(w http.ResponseWriter) {
			writeCredentialedEnrollmentFailure(w, endpoint.ErrClaimCompletionConflict)
		}, http.StatusConflict},
		{"active name conflict", func(w http.ResponseWriter) {
			writeCredentialedEnrollmentFailure(w, endpoint.ErrClaimCompletionActiveNameConflict)
		}, http.StatusConflict},
		{"device unavailable", func(w http.ResponseWriter) {
			writeDeviceAuthenticationFailure(w, device.ErrDeviceAuthenticationUnavailable)
		}, http.StatusUnauthorized},
		{"unpaired reader", func(w http.ResponseWriter) { writeDeviceAuthenticationFailure(w, device.ErrReaderPairRequired) }, http.StatusConflict},
		{"busy reader pair", func(w http.ResponseWriter) { writeDeviceAuthenticationFailure(w, device.ErrReaderPairBusy) }, http.StatusServiceUnavailable},
		{"admission", func(w http.ResponseWriter) { writeDeviceAuthenticationFailure(w, device.ErrDeviceAdmissionExceeded) }, http.StatusTooManyRequests},
		{"dependency", func(w http.ResponseWriter) { writeDeviceAuthenticationFailure(w, errors.New("database detail")) }, http.StatusServiceUnavailable},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			candidate.write(response)
			if response.Code != candidate.want || response.Header().Get("Cache-Control") != "no-store" || strings.Contains(response.Body.String(), "database detail") {
				t.Fatalf("response=%d body=%q cache=%q", response.Code, response.Body.String(), response.Header().Get("Cache-Control"))
			}
		})
	}
}

func TestAgentRouteExposesActiveNameConflictOnlyAfterCredentialDispatch(t *testing.T) {
	t.Parallel()
	config := agentRouteConfig(agentClaimsStub{})
	config.Completer = agentCompleterFunc(func(context.Context, endpoint.ClaimCompletionRequest, endpoint.EnrollmentCommitmentVerifier) (endpoint.ClaimCompletionResult, error) {
		return endpoint.ClaimCompletionResult{}, endpoint.ErrClaimCompletionActiveNameConflict
	})
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, config); err != nil {
		t.Fatal(err)
	}

	unauthorized := httptest.NewRequest(http.MethodPost, "/agent/v1/enrollment/complete", bytes.NewBufferString(agentEnrollmentCommitmentSubmissionBody()))
	unauthorized.Header.Set("Content-Type", "application/json")
	unauthorized.Header.Set("Idempotency-Key", "active-name-probe")
	unauthorizedResponse := httptest.NewRecorder()
	router.ServeHTTP(unauthorizedResponse, unauthorized)
	if unauthorizedResponse.Code != http.StatusUnauthorized || strings.Contains(unauthorizedResponse.Body.String(), "active-name-conflict") || strings.Contains(unauthorizedResponse.Body.String(), "enrollment-blocked") {
		t.Fatalf("unauthorized response=%d body=%q, want opaque unauthorized", unauthorizedResponse.Code, unauthorizedResponse.Body.String())
	}

	authorized := httptest.NewRequest(http.MethodPost, "/agent/v1/enrollment/complete", bytes.NewBufferString(agentEnrollmentCommitmentSubmissionBody()))
	authorized.Header.Set("Content-Type", "application/json")
	authorized.Header.Set("Idempotency-Key", "active-name-probe")
	authorized.Header.Set("BrewMDM-Claim-Id", agentClaimID)
	authorized.Header.Set("Authorization", "BrewMDM-Claim "+agentSecret)
	authorizedResponse := httptest.NewRecorder()
	router.ServeHTTP(authorizedResponse, authorized)
	if authorizedResponse.Code != http.StatusConflict || !strings.Contains(authorizedResponse.Body.String(), `"error":"enrollment-blocked"`) || !strings.Contains(authorizedResponse.Body.String(), `"reason":"active-name-conflict"`) || !strings.Contains(authorizedResponse.Body.String(), `"retryable":true`) {
		t.Fatalf("credentialed response=%d body=%q, want closed blocked-enrollment reason", authorizedResponse.Code, authorizedResponse.Body.String())
	}
}

const (
	agentInstanceID  = "10000000-0000-4000-8000-000000000001"
	agentClaimID     = "20000000-0000-4000-8000-000000000001"
	agentDeviceID    = "30000000-0000-4000-8000-000000000001"
	agentKeyID       = "40000000-0000-4000-8000-000000000001"
	agentChallengeID = "50000000-0000-4000-8000-000000000001"
	agentSecret      = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	agentChallenge   = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
)

var agentTime = time.Date(2026, 8, 4, 10, 0, 0, 390_164_000, time.UTC)

func agentRouteConfig(initiator AgentClaimInitiator) AgentRoutesConfig {
	return AgentRoutesConfig{Initiator: initiator, Preapproval: agentPreapprovalStub{}, Challenges: agentChallengeStub{}, Completer: agentCompleterStub{}, AuthenticationChallenges: agentAuthenticationChallengeStub{}, AuthenticationSessions: agentAuthenticationSessionStub{}, PublicOrigin: "https://control.example.test"}
}

type agentPreapprovalStub struct{}

func (agentPreapprovalStub) VerifyPreapproval(context.Context, endpoint.ClaimProofRequest, endpoint.ProofVerifier) error {
	return nil
}

type agentPreapprovalFunc func(context.Context, endpoint.ClaimProofRequest, endpoint.ProofVerifier) error

func (fn agentPreapprovalFunc) VerifyPreapproval(ctx context.Context, request endpoint.ClaimProofRequest, verifier endpoint.ProofVerifier) error {
	return fn(ctx, request, verifier)
}

type agentChallengeStub struct{}

func (agentChallengeStub) Issue(context.Context, endpoint.ClaimConsumptionChallengeRequest) (endpoint.ClaimConsumptionChallenge, error) {
	return endpoint.ClaimConsumptionChallenge{}, nil
}

type agentChallengeFunc func(context.Context, endpoint.ClaimConsumptionChallengeRequest) (endpoint.ClaimConsumptionChallenge, error)

func (fn agentChallengeFunc) Issue(ctx context.Context, request endpoint.ClaimConsumptionChallengeRequest) (endpoint.ClaimConsumptionChallenge, error) {
	return fn(ctx, request)
}

type agentCompleterStub struct{}

func (agentCompleterStub) Complete(context.Context, endpoint.ClaimCompletionRequest, endpoint.EnrollmentCommitmentVerifier) (endpoint.ClaimCompletionResult, error) {
	return endpoint.ClaimCompletionResult{}, nil
}

type agentCompleterFunc func(context.Context, endpoint.ClaimCompletionRequest, endpoint.EnrollmentCommitmentVerifier) (endpoint.ClaimCompletionResult, error)

func (fn agentCompleterFunc) Complete(ctx context.Context, request endpoint.ClaimCompletionRequest, verifier endpoint.EnrollmentCommitmentVerifier) (endpoint.ClaimCompletionResult, error) {
	return fn(ctx, request, verifier)
}

type agentAuthenticationChallengeStub struct{}

func (agentAuthenticationChallengeStub) Issue(context.Context, device.AuthenticationChallengeRequest) (device.AuthenticationChallenge, error) {
	return device.AuthenticationChallenge{}, nil
}

type agentAuthenticationChallengeFunc func(context.Context, device.AuthenticationChallengeRequest) (device.AuthenticationChallenge, error)

func (fn agentAuthenticationChallengeFunc) Issue(ctx context.Context, request device.AuthenticationChallengeRequest) (device.AuthenticationChallenge, error) {
	return fn(ctx, request)
}

type agentAuthenticationSessionStub struct{}

func (agentAuthenticationSessionStub) Complete(context.Context, device.AuthenticationSessionRequest, endpoint.ProofVerifier) (device.AuthenticationSessionResult, error) {
	return device.AuthenticationSessionResult{}, nil
}

type agentAuthenticationSessionFunc func(context.Context, device.AuthenticationSessionRequest, endpoint.ProofVerifier) (device.AuthenticationSessionResult, error)

func (fn agentAuthenticationSessionFunc) Complete(ctx context.Context, request device.AuthenticationSessionRequest, verifier endpoint.ProofVerifier) (device.AuthenticationSessionResult, error) {
	return fn(ctx, request, verifier)
}

type agentClaimsStub struct {
	initiate func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error)
}

func (stub agentClaimsStub) Initiate(ctx context.Context, input endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
	return stub.initiate(ctx, input)
}

func agentInitiationBody() string {
	curve := elliptic.P256().Params()
	publicKey := make([]byte, 65)
	publicKey[0] = 4
	curve.Gx.FillBytes(publicKey[1:33])
	curve.Gy.FillBytes(publicKey[33:])
	return `{"messageType":"interactive-claim-initiation","protocolVersion":2,"proposedDeviceName":"Test Mac","proposedPlacement":null,"publicKey":"` + base64.RawURLEncoding.EncodeToString(publicKey) + `","endpointUpdateVariant":"test"}`
}

func agentProofSubmissionBody() string {
	challenge := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	digest := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	signatureBytes := append(make([]byte, 31), 1)
	signatureBytes = append(signatureBytes, append(make([]byte, 31), 1)...)
	return `{"messageType":"proof-submission","protocolVersion":2,"challenge":"` + challenge + `","challengeId":"` + agentChallengeID + `","deviceId":"` + agentDeviceID + `","keyId":"` + agentKeyID + `","bodyDigest":"` + digest + `","signature":"` + base64.RawURLEncoding.EncodeToString(signatureBytes) + `"}`
}

func agentEnrollmentCommitmentSubmissionBody() string {
	challenge := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, int(enrollmentcommitment.DeviceEnrollmentCommitmentV1ChallengeBytes)))
	digest := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, int(enrollmentcommitment.DeviceEnrollmentCommitmentV1DigestBytes)))
	signatureBytes := append(make([]byte, 31), 1)
	signatureBytes = append(signatureBytes, append(make([]byte, 31), 1)...)
	return `{"messageType":"enrollment-commitment-submission","protocolVersion":1,"challenge":"` + challenge + `","challengeId":"` + agentChallengeID + `","deviceId":"` + agentDeviceID + `","keyId":"` + agentKeyID + `","deviceAuthorityVersion":3,"expectedPolicyKeyEpoch":7,"platform":"macos","homebrewPrefix":"/opt/homebrew","bodyDigest":"` + digest + `","signature":"` + base64.RawURLEncoding.EncodeToString(signatureBytes) + `"}`
}

func agentPlatformPrefixProposalBody() string {
	return `{"homebrewPrefix":"/opt/homebrew","platform":"macos"}`
}

func agentClaimRequest(body string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/enrollment/complete", bytes.NewBufferString(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("BrewMDM-Claim-Id", agentClaimID)
	request.Header.Set("Authorization", "BrewMDM-Claim "+agentSecret)
	return request
}
