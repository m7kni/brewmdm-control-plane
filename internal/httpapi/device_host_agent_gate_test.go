package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

const deviceGateUUID = "3f2b9c1e-6a4d-4b8e-9c0f-1a2b3c4d5e6f"

func TestBoundDeviceHostServesOnlyReviewedRoutes(t *testing.T) {
	t.Parallel()
	walked := walkFullRouter(t)
	for key := range deviceHostAgentRoutes {
		if !walked[key] || routeAuthorityManifest[key].kind != routeDevice {
			t.Errorf("allowlisted route %q must be mounted and declare device authority", key)
		}
	}
	probe, gated := newDeviceGateProbe(t, deviceGateTestOrigin)
	host := strings.TrimPrefix(deviceGateTestOrigin, "https://")
	for key := range walked {
		method, route, _ := strings.Cut(key, " ")
		methods := []string{method}
		if method == "ANY" {
			methods = []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete}
		}
		path := deviceGateConcretePath(route)
		if !deviceGateAllowlist[key] {
			path = deviceGateParameter.ReplaceAllString(route, deviceGateUUID)
			if strings.HasSuffix(path, "/*") {
				path = strings.TrimSuffix(path, "*") + "probe"
			}
		}
		for _, method := range methods {
			request := deviceGateRequest(method, path, host)
			if deviceGateAllowlist[key] || deviceHostAgentRoutes[key] {
				assertDeviceGateDelegated(t, gated, probe, request)
			} else {
				assertDeviceGateClosed(t, gated, probe, request)
			}
		}
	}
	// Positive anchors catch an empty or missing agent allowlist. Wrong
	// methods, noncanonical parameters and unpublished paths stay closed.
	assertDeviceGateDelegated(t, gated, probe, deviceGateRequest(http.MethodPost, "/agent/v1/policy/trust-bootstrap", host))
	assertDeviceGateDelegated(t, gated, probe, deviceGateRequest(http.MethodGet, "/api/v1/agent/commands", host))
	assertDeviceGateDelegated(t, gated, probe, deviceGateRequest(http.MethodPost, "/agent/v1/operations/"+deviceGateUUID+"/starts", host))
	for _, target := range []struct{ method, path string }{
		{http.MethodPost, "/agent/v1/operations/stream"},
		{http.MethodHead, "/agent/v1/operations/stream"},
		{http.MethodPost, "/agent/v1/operations/poll/"},
		{http.MethodPost, "/agent/v1/operations/p%6fll"},
		{http.MethodPost, "/agent/v1/operations/" + strings.ToUpper(deviceGateUUID) + "/starts"},
		{http.MethodPost, "/agent/v1/operations/{operationId}/starts"},
		{http.MethodPost, "/agent/v1/operations/" + deviceGateUUID + "/starts/extra"},
		{http.MethodGet, "/agent/v1/endpoint-update/packages/probe"},
		{http.MethodGet, "/api/v1/agent/unknown"},
		{http.MethodGet, "/activate-device?code=0123ABCD"},
		{http.MethodGet, "/console/devices"},
		{http.MethodPost, "/api/v1/mdm/ade/onboarding/token"},
	} {
		assertDeviceGateClosed(t, gated, probe, deviceGateRequest(target.method, target.path, host))
	}
}

func TestDeviceHostRejectsInteractiveClaimsButUsesExistingCapabilityCheck(t *testing.T) {
	t.Parallel()
	interactive := 0
	cfg := agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
		interactive++
		return endpoint.ClaimInitiationResult{
			InstanceID: agentInstanceID, ClaimID: agentClaimID, DeviceID: agentDeviceID, KeyID: agentKeyID,
			ChallengeID: agentChallengeID, ClaimSecret: agentSecret, LocatorCode: "0123ABCD", Challenge: agentChallenge,
			BodyDigest: bytes.Repeat([]byte{1}, 32), IssuedAt: agentTime,
			ClaimExpiresAt: agentTime.Add(10 * time.Minute), ChallengeExpiresAt: agentTime.Add(5 * time.Minute),
		}, nil
	}})
	preauthorised := new(deviceGatePreauthorisedClaims)
	cfg.PreauthorizedClaims = preauthorised
	router := chi.NewRouter()
	if err := MountAgentRoutes(router, cfg); err != nil {
		t.Fatal(err)
	}
	gated, err := ComposeDeviceHostGate(router, deviceGateTestOrigin, deviceGateTestOrigin)
	if err != nil {
		t.Fatal(err)
	}
	claim := func(host, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "https://"+host+"/agent/v1/enrollment/claims", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Forwarded-Host", "control.example.test")
		response := httptest.NewRecorder()
		gated.ServeHTTP(response, request)
		return response
	}
	if response := claim("STAGE.example:443", agentInitiationBody()); response.Code != http.StatusNotFound || response.Header().Get("Cache-Control") != "no-store" || interactive != 0 {
		t.Fatalf("device-origin interactive claim: status %d, calls %d; want closed 404", response.Code, interactive)
	}
	public := claim("control.example.test", agentInitiationBody())
	var created struct {
		VerificationURI string `json:"verificationUri"`
	}
	if err := json.Unmarshal(public.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if public.Code != http.StatusCreated || interactive != 1 || created.VerificationURI != cfg.PublicOrigin+"/activate-device?code=0123ABCD" {
		t.Fatalf("public interactive claim: status %d, calls %d, URI %q", public.Code, interactive, created.VerificationURI)
	}
	var capabilityClaim map[string]any
	if err := json.Unmarshal([]byte(agentInitiationBody()), &capabilityClaim); err != nil {
		t.Fatal(err)
	}
	delete(capabilityClaim, "proposedPlacement")
	capabilityClaim["messageType"] = "preauthorized-claim-initiation"
	capabilityClaim["preAuthorization"] = base64.RawURLEncoding.EncodeToString(make([]byte, deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	body, err := json.Marshal(capabilityClaim)
	if err != nil {
		t.Fatal(err)
	}
	if response := claim("stage.example", string(body)); response.Code != http.StatusForbidden || preauthorised.calls != 1 {
		t.Fatalf("device-origin capability claim: status %d, authority calls %d; want refusal from the existing authority", response.Code, preauthorised.calls)
	}
	if preauthorised.last.SerialNumber != "" || preauthorised.last.HardwareUUID != "" {
		t.Fatalf("a claim with no Mac identity passed on %q and %q", preauthorised.last.SerialNumber, preauthorised.last.HardwareUUID)
	}

	// The Mac's identity reaches the authority. Half of it is refused first.
	const hardware = "66666666-6666-4666-8666-666666666666"
	for _, item := range []struct {
		fields       map[string]any
		status, call int
	}{
		{map[string]any{"serialNumber": "SERIAL0001"}, http.StatusBadRequest, 1},
		{map[string]any{"hardwareUuid": hardware}, http.StatusBadRequest, 1},
		{map[string]any{"serialNumber": "SERIAL0001", "hardwareUuid": hardware}, http.StatusForbidden, 2},
	} {
		delete(capabilityClaim, "serialNumber")
		delete(capabilityClaim, "hardwareUuid")
		for name, value := range item.fields {
			capabilityClaim[name] = value
		}
		if body, err = json.Marshal(capabilityClaim); err != nil {
			t.Fatal(err)
		}
		if response := claim("stage.example", string(body)); response.Code != item.status || preauthorised.calls != item.call {
			t.Fatalf("claim with %v: status %d, authority calls %d; want %d and %d", item.fields, response.Code, preauthorised.calls, item.status, item.call)
		}
	}
	if preauthorised.last.SerialNumber != "SERIAL0001" || preauthorised.last.HardwareUUID != hardware {
		t.Fatalf("authority received %q and %q", preauthorised.last.SerialNumber, preauthorised.last.HardwareUUID)
	}
}

type deviceGatePreauthorisedClaims struct {
	calls int
	last  endpoint.PreauthorizedClaimInitiationInput
}

func (stub *deviceGatePreauthorisedClaims) InitiatePreauthorized(_ context.Context, input endpoint.PreauthorizedClaimInitiationInput) (endpoint.PreauthorizedClaimInitiationResult, error) {
	stub.calls++
	stub.last = input
	return endpoint.PreauthorizedClaimInitiationResult{}, endpoint.ErrPreauthorizedEnrollmentForbidden
}
