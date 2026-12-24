package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type waveTwoInventoryStub struct {
	accept func(context.Context, endpoint.SessionTokenDigest, []byte) (AgentInventoryHTTPResult, error)
}

type waveTwoComplianceStub struct {
	accept func(context.Context, endpoint.SessionTokenDigest, []byte) (AgentComplianceHTTPResult, error)
}

func (stub waveTwoComplianceStub) Accept(ctx context.Context, token endpoint.SessionTokenDigest, raw []byte) (AgentComplianceHTTPResult, error) {
	return stub.accept(ctx, token, raw)
}

func unavailableWaveTwoCompliance() waveTwoComplianceStub {
	return waveTwoComplianceStub{accept: func(context.Context, endpoint.SessionTokenDigest, []byte) (AgentComplianceHTTPResult, error) {
		return AgentComplianceHTTPResult{}, compliance.ErrUnavailable
	}}
}

func (stub waveTwoInventoryStub) Accept(ctx context.Context, token endpoint.SessionTokenDigest, raw []byte) (AgentInventoryHTTPResult, error) {
	return stub.accept(ctx, token, raw)
}

type waveTwoPolicyStub struct {
	bootstrap func(context.Context, endpoint.SessionTokenDigest) ([]byte, error)
	effective func(context.Context, endpoint.SessionTokenDigest) ([]byte, error)
}

type waveTwoAuthorityStub func(context.Context, endpoint.SessionTokenDigest) (string, error)

func (stub waveTwoAuthorityStub) Authorize(ctx context.Context, token endpoint.SessionTokenDigest) (string, error) {
	return stub(ctx, token)
}

func (stub waveTwoPolicyStub) Bootstrap(ctx context.Context, token endpoint.SessionTokenDigest) ([]byte, error) {
	return stub.bootstrap(ctx, token)
}

func (stub waveTwoPolicyStub) EffectiveForDelivery(ctx context.Context, token endpoint.SessionTokenDigest) (policy.EffectiveDelivery, error) {
	raw, err := stub.effective(ctx, token)
	return policy.EffectiveDelivery{Transport: raw}, err
}

func TestAgentInventoryRouteAuthenticatesBeforeReadingBody(t *testing.T) {
	t.Parallel()
	body := &readTrap{}
	token := bytes.Repeat([]byte{0x2a}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	router := chi.NewRouter()
	if err := MountAgentWaveTwoRoutes(router, AgentWaveTwoRoutesConfig{
		Authority: waveTwoAuthorityStub(func(context.Context, endpoint.SessionTokenDigest) (string, error) {
			return "", ErrAgentSessionUnauthorized
		}),
		Inventory: waveTwoInventoryStub{accept: func(context.Context, endpoint.SessionTokenDigest, []byte) (AgentInventoryHTTPResult, error) {
			t.Fatal("inventory service called without authority")
			return AgentInventoryHTTPResult{}, nil
		}},
		Policy:     unavailableWaveTwoPolicy(),
		Compliance: unavailableWaveTwoCompliance(),
	}); err != nil {
		t.Fatalf("MountAgentWaveTwoRoutes() error = %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/inventory/homebrew/snapshots", body)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || body.read {
		t.Fatalf("inventory response=%d bodyRead=%t", response.Code, body.read)
	}
}

func TestAgentPolicyRoutesAuthenticateBeforeReadingBody(t *testing.T) {
	t.Parallel()
	token := bytes.Repeat([]byte{0x2b}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	router := chi.NewRouter()
	if err := MountAgentWaveTwoRoutes(router, AgentWaveTwoRoutesConfig{
		Authority: waveTwoAuthorityStub(func(context.Context, endpoint.SessionTokenDigest) (string, error) {
			return "", ErrAgentSessionUnauthorized
		}),
		Inventory: waveTwoInventoryStub{accept: func(context.Context, endpoint.SessionTokenDigest, []byte) (AgentInventoryHTTPResult, error) {
			t.Fatal("inventory service should not be called")
			return AgentInventoryHTTPResult{}, nil
		}},
		Policy: waveTwoPolicyStub{
			bootstrap: func(context.Context, endpoint.SessionTokenDigest) ([]byte, error) {
				t.Fatal("bootstrap service called without authority")
				return nil, nil
			},
			effective: func(context.Context, endpoint.SessionTokenDigest) ([]byte, error) {
				t.Fatal("effective-policy service called without authority")
				return nil, nil
			},
		},
		Compliance: unavailableWaveTwoCompliance(),
	}); err != nil {
		t.Fatalf("MountAgentWaveTwoRoutes() error = %v", err)
	}
	for _, test := range []struct {
		method string
		path   string
	}{
		{method: http.MethodPost, path: "/agent/v1/policy/trust-bootstrap"},
		{method: http.MethodGet, path: "/agent/v1/policy/effective"},
	} {
		t.Run(test.method+test.path, func(t *testing.T) {
			body := &readTrap{}
			request := httptest.NewRequest(test.method, test.path, body)
			request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized || body.read {
				t.Fatalf("response=%d bodyRead=%t", response.Code, body.read)
			}
		})
	}
}

func TestAgentContainmentRouteAuthenticatesBeforeReadingBody(t *testing.T) {
	t.Parallel()
	token := bytes.Repeat([]byte{0x2c}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	body := &readTrap{}
	router := chi.NewRouter()
	if err := MountAgentWaveTwoRoutes(router, AgentWaveTwoRoutesConfig{
		Authority: waveTwoAuthorityStub(func(context.Context, endpoint.SessionTokenDigest) (string, error) {
			return "", ErrAgentSessionUnauthorized
		}),
		Inventory: waveTwoInventoryStub{accept: func(context.Context, endpoint.SessionTokenDigest, []byte) (AgentInventoryHTTPResult, error) {
			return AgentInventoryHTTPResult{}, io.EOF
		}},
		Policy: unavailableWaveTwoPolicy(),
		Compliance: waveTwoComplianceStub{accept: func(context.Context, endpoint.SessionTokenDigest, []byte) (AgentComplianceHTTPResult, error) {
			t.Fatal("compliance service called without authority")
			return AgentComplianceHTTPResult{}, nil
		}},
	}); err != nil {
		t.Fatalf("MountAgentWaveTwoRoutes() error = %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/policy/homebrew/containment-reports", body)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || body.read {
		t.Fatalf("response=%d bodyRead=%t", response.Code, body.read)
	}
}

func TestValidContainmentReceiptOutcomeRejectsUnknownValues(t *testing.T) {
	t.Parallel()
	if !validContainmentReceiptOutcome(protocol.HomebrewContainmentOutcomeV1ContainmentBreach) {
		t.Fatal("known containment outcome rejected")
	}
	if validContainmentReceiptOutcome(protocol.HomebrewContainmentOutcomeV1("invented-outcome")) {
		t.Fatal("invented containment outcome accepted")
	}
}

func TestAgentWaveTwoRoutesReturnClosedInventoryAndExactPolicyDocuments(t *testing.T) {
	t.Parallel()
	token := bytes.Repeat([]byte{0x2a}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	authorization := "Bearer " + base64.RawURLEncoding.EncodeToString(token)
	collectedAt := time.Date(2026, time.August, 4, 20, 0, 0, 0, time.UTC)
	acceptedAt := collectedAt.Add(time.Minute)
	router := chi.NewRouter()
	if err := MountAgentWaveTwoRoutes(router, AgentWaveTwoRoutesConfig{
		Authority: waveTwoAuthorityStub(func(context.Context, endpoint.SessionTokenDigest) (string, error) {
			return "123e4567-e89b-42d3-a456-426614174000", nil
		}),
		Inventory: waveTwoInventoryStub{accept: func(_ context.Context, digest endpoint.SessionTokenDigest, raw []byte) (AgentInventoryHTTPResult, error) {
			if len(digest) == 0 || string(raw) != `{}` {
				t.Fatalf("inventory request digest=%x raw=%s", digest, raw)
			}
			return AgentInventoryHTTPResult{Status: "committed", Receipt: AgentInventoryHTTPReceipt{ID: "123e4567-e89b-42d3-a456-426614174010", CollectedAt: collectedAt, AcceptedAt: acceptedAt, BecameCurrent: true}}, nil
		}},
		Policy: waveTwoPolicyStub{
			bootstrap: func(context.Context, endpoint.SessionTokenDigest) ([]byte, error) {
				return []byte(`{"bootstrap":true}`), nil
			},
			effective: func(context.Context, endpoint.SessionTokenDigest) ([]byte, error) {
				return []byte(`{"effective":true}`), nil
			},
		},
		Compliance: waveTwoComplianceStub{accept: func(_ context.Context, digest endpoint.SessionTokenDigest, raw []byte) (AgentComplianceHTTPResult, error) {
			if len(digest) == 0 || string(raw) != `{}` {
				t.Fatalf("compliance request digest=%x raw=%s", digest, raw)
			}
			return AgentComplianceHTTPResult{Status: "committed", Receipt: AgentComplianceHTTPReceipt{
				ExecutionID: "123e4567-e89b-42d3-a456-426614174011", AcceptedAt: acceptedAt,
				ComplianceStatus: "non-compliant", Outcome: protocol.HomebrewContainmentOutcomeV1ContainmentBreach,
			}}, nil
		}},
	}); err != nil {
		t.Fatalf("MountAgentWaveTwoRoutes() error = %v", err)
	}

	inventoryRequest := httptest.NewRequest(http.MethodPost, "/agent/v1/inventory/homebrew/snapshots", bytes.NewBufferString(`{}`))
	inventoryRequest.Header.Set("Content-Type", "application/json")
	inventoryRequest.Header.Set("Authorization", authorization)
	inventoryResponse := httptest.NewRecorder()
	router.ServeHTTP(inventoryResponse, inventoryRequest)
	if inventoryResponse.Code != http.StatusOK || inventoryResponse.Header().Get("Cache-Control") != "no-store" || inventoryResponse.Body.String() != `{"receipt":{"acceptedAt":"2026-08-04T20:01:00Z","becameCurrent":true,"collectedAt":"2026-08-04T20:00:00Z","id":"123e4567-e89b-42d3-a456-426614174010"},"status":"committed"}`+"\n" {
		t.Fatalf("inventory response=%d headers=%v body=%s", inventoryResponse.Code, inventoryResponse.Header(), inventoryResponse.Body.String())
	}

	containmentRequest := httptest.NewRequest(http.MethodPost, "/agent/v1/policy/homebrew/containment-reports", bytes.NewBufferString(`{}`))
	containmentRequest.Header.Set("Content-Type", "application/json")
	containmentRequest.Header.Set("Authorization", authorization)
	containmentResponse := httptest.NewRecorder()
	router.ServeHTTP(containmentResponse, containmentRequest)
	if containmentResponse.Code != http.StatusOK || containmentResponse.Header().Get("Cache-Control") != "no-store" || containmentResponse.Body.String() != `{"receipt":{"acceptedAt":"2026-08-04T20:01:00Z","complianceStatus":"non-compliant","executionId":"123e4567-e89b-42d3-a456-426614174011","outcome":"containment-breach"},"status":"committed"}`+"\n" {
		t.Fatalf("containment response=%d headers=%v body=%s", containmentResponse.Code, containmentResponse.Header(), containmentResponse.Body.String())
	}

	for _, test := range []struct{ method, path, body string }{
		{http.MethodPost, "/agent/v1/policy/trust-bootstrap", `{"bootstrap":true}`},
		{http.MethodGet, "/agent/v1/policy/effective", `{"effective":true}`},
	} {
		request := httptest.NewRequest(test.method, test.path, nil)
		request.Header.Set("Authorization", authorization)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json" || response.Header().Get("Cache-Control") != "no-store" || response.Body.String() != test.body {
			t.Fatalf("%s %s response=%d headers=%v body=%s", test.method, test.path, response.Code, response.Header(), response.Body.String())
		}
	}
}

func TestAgentEffectivePolicyRouteReturnsNoAssignmentAsNotFound(t *testing.T) {
	t.Parallel()
	token := bytes.Repeat([]byte{0x2d}, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	router := chi.NewRouter()
	if err := MountAgentWaveTwoRoutes(router, AgentWaveTwoRoutesConfig{
		Authority: waveTwoAuthorityStub(func(context.Context, endpoint.SessionTokenDigest) (string, error) {
			return "123e4567-e89b-42d3-a456-426614174000", nil
		}),
		Inventory: waveTwoInventoryStub{accept: func(context.Context, endpoint.SessionTokenDigest, []byte) (AgentInventoryHTTPResult, error) {
			return AgentInventoryHTTPResult{}, io.EOF
		}},
		Policy: waveTwoPolicyStub{
			bootstrap: func(context.Context, endpoint.SessionTokenDigest) ([]byte, error) {
				return nil, policy.ErrPolicyNotFound
			},
			effective: func(context.Context, endpoint.SessionTokenDigest) ([]byte, error) {
				return nil, policy.ErrPolicyNotFound
			},
		},
		Compliance: unavailableWaveTwoCompliance(),
	}); err != nil {
		t.Fatalf("MountAgentWaveTwoRoutes() error = %v", err)
	}

	request := httptest.NewRequest(http.MethodGet, "/agent/v1/policy/effective", nil)
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("effective policy without assignment response=%d body=%s", response.Code, response.Body.String())
	}
}

type readTrap struct{ read bool }

func (body *readTrap) Read([]byte) (int, error) {
	body.read = true
	return 0, errors.New("must not read")
}
func (*readTrap) Close() error { return nil }

func unavailableWaveTwoPolicy() waveTwoPolicyStub {
	return waveTwoPolicyStub{
		bootstrap: func(context.Context, endpoint.SessionTokenDigest) ([]byte, error) { return nil, io.EOF },
		effective: func(context.Context, endpoint.SessionTokenDigest) ([]byte, error) { return nil, io.EOF },
	}
}
