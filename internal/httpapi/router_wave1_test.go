package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

type waveOneObserver struct{ events []obs.RequestEvent }

type waveOneReadinessFunc func(context.Context) error

func (fn waveOneReadinessFunc) Ready(ctx context.Context) error { return fn(ctx) }

func (observer *waveOneObserver) RequestCompleted(_ context.Context, event obs.RequestEvent) {
	observer.events = append(observer.events, event)
}

func TestRouterMountsOnlyFrozenWaveOneAgentAndOwnerPaths(t *testing.T) {
	t.Parallel()
	agent, rotation, owner, revocation := waveOneRouteConfigs()
	router, err := NewRouter(RouterConfig{
		ReleaseVersion:  "test-release",
		Ready:           waveOneReadinessFunc(func(context.Context) error { return nil }),
		Agent:           &agent,
		AgentRotation:   &rotation,
		OwnerEnrollment: &owner,
		OwnerRevocation: &revocation,
	})
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}

	for _, path := range []string{
		"/agent/v1/enrollment/claims",
		"/agent/v1/enrollment/challenges",
		"/agent/v1/enrollment/reader-selection",
		"/agent/v1/enrollment/complete",
		"/agent/v1/authentication/challenges",
		"/agent/v1/authentication/session",
		"/agent/v1/device-key-rotation/challenges",
		"/agent/v1/device-key-rotation/complete",
		"/api/v1/device-enrollment/claims/33333333-3333-4333-8333-333333333333/approve",
		"/api/v1/device-enrollment/claims/33333333-3333-4333-8333-333333333333/reject",
		"/api/v1/devices/33333333-3333-4333-8333-333333333333/revoke",
	} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(`{}`))
		router.ServeHTTP(response, request)
		if response.Code == http.StatusNotFound || response.Code == http.StatusMethodNotAllowed {
			t.Fatalf("POST %s was not mounted: status=%d body=%q", path, response.Code, response.Body.String())
		}

		response = httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodHead, path, nil))
		if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("HEAD %s = %d cache=%q, want closed 405", path, response.Code, response.Header().Get("Cache-Control"))
		}
	}

	for _, path := range []string{
		"/agent/v1/inventory",
		"/agent/v1/policies",
		"/agent/v1/commands",
	} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(`{}`)))
		if response.Code != http.StatusNotFound {
			t.Fatalf("Wave 2 path %s = %d, want unmounted 404", path, response.Code)
		}
	}
}

func TestWaveOneOpenAPIExactlyMatchesMountedPathsAndStatuses(t *testing.T) {
	t.Parallel()
	agent, rotation, owner, revocation := waveOneRouteConfigs()
	router, err := NewRouter(RouterConfig{
		ReleaseVersion:  "test-release",
		Ready:           waveOneReadinessFunc(func(context.Context) error { return nil }),
		Agent:           &agent,
		AgentRotation:   &rotation,
		OwnerEnrollment: &owner,
		OwnerRevocation: &revocation,
	})
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	var document struct {
		Paths map[string]struct {
			Post struct {
				Responses map[string]json.RawMessage `json:"responses"`
			} `json:"post"`
			Head struct {
				Responses map[string]json.RawMessage `json:"responses"`
			} `json:"head"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatalf("decode OpenAPI: %v", err)
	}
	want := map[string][]string{
		"/agent/v1/enrollment/claims":                        {"201", "400", "404", "405", "429", "503"},
		"/agent/v1/enrollment/challenges":                    {"200", "400", "401", "405", "503"},
		"/agent/v1/enrollment/reader-selection":              {"200", "204", "400", "401", "403", "404", "405"},
		"/agent/v1/enrollment/complete":                      {"200", "204", "400", "401", "405", "409", "503"},
		"/agent/v1/authentication/challenges":                {"200", "400", "401", "405", "409", "429", "503"},
		"/agent/v1/authentication/session":                   {"200", "400", "401", "405", "409", "429", "503"},
		"/agent/v1/device-key-rotation/challenges":           {"200", "400", "401", "405", "409", "503"},
		"/agent/v1/device-key-rotation/complete":             {"200", "400", "401", "405", "409", "429", "503"},
		"/api/v1/device-enrollment/claims/{claimId}/approve": {"200", "400", "401", "403", "404", "405", "409", "503"},
		"/api/v1/device-enrollment/claims/{claimId}/reject":  {"200", "400", "401", "403", "404", "405", "409", "503"},
		"/api/v1/devices/{deviceId}/revoke":                  {"200", "400", "401", "403", "404", "405", "409", "503"},
	}
	for path, statuses := range want {
		operation, ok := document.Paths[path]
		if !ok {
			t.Fatalf("OpenAPI lacks mounted Wave 1 path %q", path)
		}
		if len(operation.Post.Responses) != len(statuses) {
			t.Fatalf("OpenAPI statuses for %s = %v, want %v", path, operation.Post.Responses, statuses)
		}
		for _, status := range statuses {
			if operation.Post.Responses[status] == nil {
				t.Fatalf("OpenAPI statuses for %s lack %s: %v", path, status, operation.Post.Responses)
			}
		}
		if len(operation.Head.Responses) != 1 || operation.Head.Responses["405"] == nil {
			t.Fatalf("OpenAPI HEAD statuses for %s = %v, want only 405", path, operation.Head.Responses)
		}
	}
	for path := range document.Paths {
		if strings.HasPrefix(path, "/agent/v1/") {
			if _, ok := want[path]; !ok {
				t.Fatalf("OpenAPI exposes undeclared agent path %q", path)
			}
		}
	}
	var rawDocument map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &rawDocument); err != nil {
		t.Fatalf("decode raw OpenAPI: %v", err)
	}
	paths := rawDocument["paths"].(map[string]any)
	schemas := rawDocument["components"].(map[string]any)["schemas"].(map[string]any)
	for _, name := range []string{"DeviceEnrollmentClaimInitiationV2", "EnrollmentPlatformPrefixProposalV1", "EnrollmentReaderSelectionV1", "EnrollmentReaderPairProposalV1", "EnrollmentCommitmentChallengeV1", "EnrollmentCommitmentSubmissionV1", "EnrollmentReceiptV2"} {
		schema, ok := schemas[name].(map[string]any)
		if !ok || schema["additionalProperties"] != false {
			t.Fatalf("enrollment commitment schema %q is absent or open: %#v", name, schemas[name])
		}
	}
	initiation := schemas["DeviceEnrollmentClaimInitiationV2"].(map[string]any)
	if !reflect.DeepEqual(initiation["required"], []any{"messageType", "protocolVersion", "proposedDeviceName", "proposedPlacement", "publicKey", "endpointUpdateVariant"}) ||
		!reflect.DeepEqual(initiation["properties"].(map[string]any)["endpointUpdateVariant"].(map[string]any)["enum"], []any{"test", "production"}) {
		t.Fatalf("enrollment initiation variant schema = %#v", initiation)
	}
	claimOperation := paths["/agent/v1/enrollment/claims"].(map[string]any)["post"].(map[string]any)
	claimSchema := claimOperation["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if claimSchema["$ref"] != "#/components/schemas/DeviceEnrollmentClaimInitiationV2" {
		t.Fatalf("enrollment claim request schema = %#v", claimSchema)
	}
	proposal := schemas["EnrollmentPlatformPrefixProposalV1"].(map[string]any)
	if !reflect.DeepEqual(proposal["required"], []any{"platform", "homebrewPrefix"}) {
		t.Fatalf("enrollment platform/prefix proposal schema = %#v", proposal)
	}
	proposalProperties := proposal["properties"].(map[string]any)
	if proposalProperties["platform"].(map[string]any)["const"] != "macos" || proposalProperties["homebrewPrefix"].(map[string]any)["const"] != "/opt/homebrew" {
		t.Fatalf("enrollment platform/prefix proposal values = %#v", proposalProperties)
	}
	challengeOperation := paths["/agent/v1/enrollment/challenges"].(map[string]any)["post"].(map[string]any)
	challengeRequest := challengeOperation["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if !reflect.DeepEqual(challengeRequest["oneOf"], []any{map[string]any{"$ref": "#/components/schemas/EnrollmentPlatformPrefixProposalV1"}, map[string]any{"$ref": "#/components/schemas/EnrollmentReaderPairProposalV1"}}) {
		t.Fatalf("enrollment challenge request schema = %#v", challengeRequest)
	}
	for _, schemaName := range []string{"EnrollmentCommitmentChallengeV1", "EnrollmentCommitmentSubmissionV1"} {
		schema := schemas[schemaName].(map[string]any)
		required := schema["required"].([]any)
		properties := schema["properties"].(map[string]any)
		for _, field := range []string{"platform", "homebrewPrefix"} {
			if !slices.Contains(required, any(field)) || properties[field] == nil {
				t.Fatalf("%s omitted required %s: %#v", schemaName, field, schema)
			}
		}
	}
	receiptProperties := schemas["EnrollmentReceiptV2"].(map[string]any)["properties"].(map[string]any)
	for _, name := range []string{"deviceAuthorityVersion", "expectedPolicyKeyEpoch"} {
		if _, ok := receiptProperties[name]; !ok {
			t.Fatalf("enrollment receipt omitted committed floor %q: %#v", name, receiptProperties)
		}
	}
	enrollmentCompletion := paths["/agent/v1/enrollment/complete"].(map[string]any)["post"].(map[string]any)
	completionRequest := enrollmentCompletion["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if variants, ok := completionRequest["oneOf"].([]any); !ok || len(variants) != 2 {
		t.Fatalf("enrollment completion request does not branch preapproval/final commitment: %#v", completionRequest)
	}
	for path, wantHeaders := range map[string][]string{
		"/agent/v1/device-key-rotation/challenges": {"Authorization"},
		"/agent/v1/device-key-rotation/complete":   {"Authorization", "Idempotency-Key", "BrewMDM-Lifecycle-Operation-Id"},
	} {
		operation := paths[path].(map[string]any)["post"].(map[string]any)
		parameters := operation["parameters"].([]any)
		if len(parameters) != len(wantHeaders) {
			t.Fatalf("rotation parameters for %s = %#v", path, parameters)
		}
		for index, wantHeader := range wantHeaders {
			parameter := parameters[index].(map[string]any)
			if parameter["name"] != wantHeader || parameter["in"] != "header" || parameter["required"] != true {
				t.Fatalf("rotation parameter %d for %s = %#v", index, path, parameter)
			}
		}
		requestSchema := operation["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		if requestSchema["additionalProperties"] != false {
			t.Fatalf("rotation request schema for %s is not closed: %#v", path, requestSchema)
		}
		responseSchema := operation["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		if path == "/agent/v1/device-key-rotation/complete" {
			if variants, ok := responseSchema["oneOf"].([]any); !ok || len(variants) != 2 {
				t.Fatalf("rotation completion response schema = %#v", responseSchema)
			}
		} else if responseSchema["additionalProperties"] != false {
			t.Fatalf("rotation challenge response schema is not closed: %#v", responseSchema)
		}
	}
	revocationOperation := paths["/api/v1/devices/{deviceId}/revoke"].(map[string]any)["post"]
	var expectedRevocationOperation any
	if err := json.Unmarshal([]byte(`{
		"description":"Revoke all authority for a managed endpoint",
		"parameters":[
			{"name":"deviceId","in":"path","required":true,"schema":{"type":"string","format":"uuid"}},
			{"name":"Idempotency-Key","in":"header","required":true,"schema":{"type":"string"}},
			{"name":"Sec-Fetch-Site","in":"header","required":true,"schema":{"const":"same-origin"}},
			{"name":"Sec-Fetch-Mode","in":"header","required":true,"schema":{"const":"cors"}},
			{"name":"X-CSRF-Token","in":"header","required":true,"schema":{"type":"string"},"description":"Must match the paired CSRF cookie."},
			{"name":"Origin","in":"header","required":true,"schema":{"type":"string","format":"uri"},"description":"Must match the configured origin."}
		],
		"requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","properties":{},"additionalProperties":false}}}},
		"responses":{
			"200":{"description":"OK","content":{"application/json":{"schema":{"type":"object","additionalProperties":false,"required":["messageType","protocolVersion","receipt"],"properties":{"messageType":{"const":"device-revocation-result"},"protocolVersion":{"const":1},"receipt":{"type":"object","additionalProperties":false,"required":["schemaVersion","deviceId","oldKeyId","generation","authorityVersion","committedAt","publicState"],"properties":{"schemaVersion":{"const":1},"deviceId":{"type":"string","format":"uuid"},"oldKeyId":{"type":"string","format":"uuid"},"generation":{"type":"integer"},"authorityVersion":{"type":"integer"},"committedAt":{"type":"integer"},"publicState":{"const":"revoked"}}}}}}}},
			"400":{"description":"Bad Request","content":{"application/json":{"schema":{"$ref":"#/components/schemas/OperationFailure"}}}},
			"401":{"description":"Unauthorized","content":{"application/json":{"schema":{"$ref":"#/components/schemas/OperationFailure"}}}},
			"403":{"description":"Forbidden","content":{"application/json":{"schema":{"$ref":"#/components/schemas/OperationFailure"}}}},
			"404":{"description":"Not Found","content":{"application/json":{"schema":{"$ref":"#/components/schemas/OperationFailure"}}}},
			"405":{"description":"Method Not Allowed"},
			"409":{"description":"Conflict","content":{"application/json":{"schema":{"$ref":"#/components/schemas/OperationFailure"}}}},
			"503":{"description":"Service Unavailable","content":{"application/json":{"schema":{"$ref":"#/components/schemas/OperationFailure"}}}}
		}
	}`), &expectedRevocationOperation); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(revocationOperation, expectedRevocationOperation) {
		t.Fatalf("revocation OpenAPI = %#v, want %#v", revocationOperation, expectedRevocationOperation)
	}
}

func TestWaveOneTelemetryUsesOnlyClosedTemplatesAndStatuses(t *testing.T) {
	t.Parallel()
	agent, rotation, owner, revocation := waveOneRouteConfigs()
	observer := &waveOneObserver{}
	router, err := NewRouter(RouterConfig{
		ReleaseVersion:  "test-release",
		Ready:           waveOneReadinessFunc(func(context.Context) error { return nil }),
		Agent:           &agent,
		AgentRotation:   &rotation,
		OwnerEnrollment: &owner,
		OwnerRevocation: &revocation,
		Observe:         observer,
	})
	if err != nil {
		t.Fatalf("NewRouter() error = %v", err)
	}

	const claimID = "33333333-3333-4333-8333-333333333333"
	request := httptest.NewRequest(http.MethodPost, "/api/v1/device-enrollment/claims/"+claimID+"/approve?token=must-not-appear", bytes.NewBufferString(`{"credential":"must-not-appear"}`))
	request.Header.Set("Authorization", "Bearer must-not-appear")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if len(observer.events) != 1 {
		t.Fatalf("observed events = %#v, want one", observer.events)
	}
	event := observer.events[0]
	if event.Method != obs.MethodPost || event.Route != obs.RouteOwnerEnrollmentApprove || event.StatusCode != response.Code {
		t.Fatalf("observed event = %#v, response=%d", event, response.Code)
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{claimID, "must-not-appear", "Authorization", "credential"} {
		if bytes.Contains(encoded, []byte(forbidden)) {
			t.Fatalf("telemetry event contains request data %q: %s", forbidden, encoded)
		}
	}

	observer.events = nil
	revocationRequest := httptest.NewRequest(http.MethodPost, "/api/v1/devices/"+claimID+"/revoke?credential=must-not-appear", bytes.NewBufferString(`{"credential":"must-not-appear"}`))
	revocationRequest.Header.Set("Authorization", "Bearer must-not-appear")
	revocationResponse := httptest.NewRecorder()
	router.ServeHTTP(revocationResponse, revocationRequest)
	if len(observer.events) != 1 || observer.events[0].Route != obs.RouteOwnerDeviceRevoke || observer.events[0].StatusCode != revocationResponse.Code {
		t.Fatalf("revocation telemetry = %#v, response=%d", observer.events, revocationResponse.Code)
	}
	revocationEncoded, err := json.Marshal(observer.events[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{claimID, "must-not-appear", "Authorization", "credential"} {
		if bytes.Contains(revocationEncoded, []byte(forbidden)) {
			t.Fatalf("revocation telemetry contains request data %q: %s", forbidden, revocationEncoded)
		}
	}

	observer.events = nil
	rotationRequest := httptest.NewRequest(http.MethodPost, "/agent/v1/device-key-rotation/complete?deviceId="+claimID, bytes.NewBufferString(`{"credential":"must-not-appear"}`))
	rotationRequest.Header.Set("Authorization", "Bearer must-not-appear")
	rotationResponse := httptest.NewRecorder()
	router.ServeHTTP(rotationResponse, rotationRequest)
	if len(observer.events) != 1 || observer.events[0].Route != obs.RouteAgentRotationComplete || observer.events[0].StatusCode != rotationResponse.Code {
		t.Fatalf("rotation telemetry = %#v, response=%d", observer.events, rotationResponse.Code)
	}
	rotationEncoded, err := json.Marshal(observer.events[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{claimID, "must-not-appear", "Authorization", "credential"} {
		if bytes.Contains(rotationEncoded, []byte(forbidden)) {
			t.Fatalf("rotation telemetry contains request data %q: %s", forbidden, rotationEncoded)
		}
	}

	observer.events = nil
	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/agent/v1/inventory?deviceId="+claimID, bytes.NewBufferString(`{}`)))
	// All requests now produce server observations, but an unmatched URL must
	// use the bounded empty route rather than leaking the concrete path.
	if len(observer.events) != 1 || observer.events[0].Route != "" || observer.events[0].StatusCode != http.StatusNotFound || observer.events[0].Duration <= 0 {
		t.Fatalf("unmounted path telemetry is not bounded: %#v", observer.events)
	}
	encoded, err = json.Marshal(observer.events[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"/agent/v1/inventory", claimID, "deviceId"} {
		if bytes.Contains(encoded, []byte(forbidden)) {
			t.Fatalf("unmatched telemetry leaked request data %q: %s", forbidden, encoded)
		}
	}
}

func waveOneRouteConfigs() (AgentRoutesConfig, AgentRotationRoutesConfig, OwnerEnrollmentRoutesConfig, OwnerRevocationRoutesConfig) {
	agent := agentRouteConfig(agentClaimsStub{initiate: func(context.Context, endpoint.ClaimInitiationInput) (endpoint.ClaimInitiationResult, error) {
		return endpoint.ClaimInitiationResult{}, nil
	}})
	owner := OwnerEnrollmentRoutesConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return auth.Session{}, auth.ErrSessionUnavailable
		}),
		Service: ownerEnrollmentServiceStub{
			authorize: func(context.Context, auth.Session) error { return ErrOwnerEnrollmentForbidden },
			lookup: func(context.Context, auth.Session, endpoint.LocatorDigest) (endpoint.ClaimProjection, error) {
				return endpoint.ClaimProjection{}, ErrOwnerEnrollmentNotFound
			},
			decide: func(context.Context, auth.Session, ownerEnrollmentDecision) (endpoint.ApprovalReceipt, error) {
				return endpoint.ApprovalReceipt{}, ErrOwnerEnrollmentInvalidState
			},
		},
		ExpectedOrigin: ownerEnrollmentTestOrigin,
	}
	revocation := OwnerRevocationRoutesConfig{
		Sessions: owner.Sessions,
		Service: ownerRevocationServiceFunc(func(context.Context, device.OwnerRevocationRequest) (device.OwnerRevocationReceipt, error) {
			return device.OwnerRevocationReceipt{}, device.ErrDeviceRevocationForbidden
		}),
		ExpectedOrigin: ownerEnrollmentTestOrigin,
	}
	rotation := AgentRotationRoutesConfig{Service: agentRotationServiceStub{
		issue: func(context.Context, device.RotationChallengeRequest) (device.RotationChallenges, error) {
			return device.RotationChallenges{}, device.ErrDeviceRotationUnauthorized
		},
		complete: func(context.Context, device.RotationCompletionRequest) (device.RotationResult, error) {
			return device.RotationResult{}, device.ErrDeviceRotationUnauthorized
		},
	}}
	return agent, rotation, owner, revocation
}
