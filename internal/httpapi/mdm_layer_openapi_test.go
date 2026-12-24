package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// validateLayerResponse compiles the schema actually published by the generated document.
func validateLayerResponse(t *testing.T, document map[string]any, path, method, status string, body []byte) error {
	t.Helper()
	response := document["paths"].(map[string]any)[path].(map[string]any)[method].(map[string]any)["responses"].(map[string]any)[status].(map[string]any)
	schema := response["content"].(map[string]any)["application/json"].(map[string]any)["schema"]
	resource := map[string]any{"components": document["components"], "allOf": []any{schema}}
	encoded, err := json.Marshal(resource)
	if err != nil {
		t.Fatal(err)
	}
	var decoded any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err := compiler.AddResource("https://example.test/mdm-layer-response", decoded); err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile("https://example.test/mdm-layer-response")
	if err != nil {
		t.Fatal(err)
	}
	var value any
	if err := json.Unmarshal(body, &value); err != nil {
		t.Fatal(err)
	}
	return compiled.Validate(value)
}

func TestMDMLayerPublishedResponseContracts(t *testing.T) {
	t.Parallel()
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return profileSessionForRoute(), nil
	})
	config := RouterConfig{ReleaseVersion: "test", Ready: mdmProfileOpenAPIReadiness{}, MDMProfiles: &MDMProfileRoutesConfig{Sessions: sessions, Service: profileListNotFoundService{&mdmProfileServiceStub{}}, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096}, MDMLayer: &MDMLayerRoutesConfig{Sessions: sessions, Authoring: layerOpenAPIDependencies{}, Correlation: layerOpenAPIDependencies{}, Control: layerOpenAPIDependencies{}, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096}}
	router, err := NewRouter(config)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("OpenAPI status %d: %s", response.Code, response.Body.String())
	}
	var document map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	removalPath := "/api/v1/mdm/profiles/removals"
	for _, tc := range []struct {
		name    string
		removal profiles.Removal
	}{
		{"direct", profiles.Removal{EnrolmentID: "11111111-1111-4111-8111-111111111111", PayloadIdentifier: "com.example.profile", CommandUUID: "22222222-2222-4222-8222-222222222222", RequestedAt: time.Now().UTC(), State: "queued"}},
		{"layer-owned", profiles.Removal{EnrolmentID: "11111111-1111-4111-8111-111111111111", PayloadIdentifier: "com.example.profile", RequestedAt: time.Now().UTC(), State: "evaluation_pending", LayerAssignmentID: "33333333-3333-4333-8333-333333333333", LayerRevision: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := json.Marshal(map[string]any{"removal": tc.removal})
			if err != nil {
				t.Fatal(err)
			}
			if err := validateLayerResponse(t, document, removalPath, "post", "202", body); err != nil {
				t.Errorf("real removal DTO rejected: %v", err)
			}
		})
	}
	for _, body := range []string{
		`{"removal":{"enrolmentId":"11111111-1111-4111-8111-111111111111","payloadIdentifier":"com.example.profile","commandUuid":"not-a-uuid","requestedAt":"2026-09-28T00:00:00Z","state":"queued"}}`,
		`{"removal":{"enrolmentId":"11111111-1111-4111-8111-111111111111","payloadIdentifier":"com.example.profile","commandUuid":"","requestedAt":"2026-09-28T00:00:00Z","state":"evaluation_pending"}}`,
	} {
		if err := validateLayerResponse(t, document, removalPath, "post", "202", []byte(body)); err == nil {
			t.Errorf("invalid removal accepted: %s", body)
		}
	}
	// An authenticated request with an unsupported authoring kind is rejected by the mounted handler.
	request := httptest.NewRequest(http.MethodPost, "/api/v1/mdm/layer-assignments", strings.NewReader(`{"authoringKind":"unsupported","selector":{"kind":"device"},"displayName":"test","claim":{}}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", "0123456789abcdef")
	addOnboardingBrowserCredentials(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unsupported authoringKind status %d: %s", response.Code, response.Body.String())
	}
	if err := validateLayerResponse(t, document, "/api/v1/mdm/layer-assignments", "post", "422", response.Body.Bytes()); err != nil {
		t.Errorf("actual unsupported authoringKind response rejected: %v", err)
	}
	invalid := httptest.NewRecorder()
	layerFailure(invalid, layercompose.ErrInvalid)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid claim status %d: %s", invalid.Code, invalid.Body.String())
	}
	if err := validateLayerResponse(t, document, "/api/v1/mdm/layer-assignments", "post", "422", invalid.Body.Bytes()); err != nil {
		t.Errorf("actual validation error rejected: %v", err)
	}
	if err := validateLayerResponse(t, document, "/api/v1/mdm/layer-assignments/{assignmentId}/revisions", "post", "422", invalid.Body.Bytes()); err != nil {
		t.Errorf("actual revision validation error rejected: %v", err)
	}
	if err := validateLayerResponse(t, document, "/api/v1/mdm/layer-assignments/{assignmentId}/revisions", "post", "422", response.Body.Bytes()); err == nil {
		t.Error("non-create operation advertises unsupported authoringKind error")
	}
	t.Run("rejection diagnostics match the published contracts", func(t *testing.T) {
		for _, example := range []struct{ path, body string }{
			{"/api/v1/mdm/layer-assignments/{assignmentId}/members", `{"assignmentId":"11111111-1111-4111-8111-111111111111","items":[{"enrolmentId":"22222222-2222-4222-8222-222222222222","deviceName":null,"membership":"member","state":"rejected","selectedRoute":null,"updatedAt":null,"rejectionReason":"profile-uuid-reused"}],"nextCursor":null}`},
			{"/api/v1/mdm/profiles/enrolments/{enrolmentId}", `{"deliveries":[{"id":null,"profileId":"11111111-1111-4111-8111-111111111111","profileIdentifier":"com.example.profile","profileUuid":"22222222-2222-4222-8222-222222222222","displayName":"Profile","payloadTypes":[],"commandUuid":null,"source":"raw_upload","requestedAt":"2026-12-08T00:00:00Z","state":"rejected","rejectionReason":"profile-uuid-reused"}]}`},
		} {
			if err := validateLayerResponse(t, document, example.path, "get", "200", []byte(example.body)); err != nil {
				t.Errorf("rejected delivery row for %s: %v", example.path, err)
			}
			invalidTarget := strings.Replace(example.body, "profile-uuid-reused", "profile-invalid-for-target", 1)
			if err := validateLayerResponse(t, document, example.path, "get", "200", []byte(invalidTarget)); err != nil {
				t.Errorf("target validation rejection for %s: %v", example.path, err)
			}
			overlap := strings.Replace(example.body, "profile-uuid-reused", "interactive-profile-overlap", 1)
			if err := validateLayerResponse(t, document, example.path, "get", "200", []byte(overlap)); err != nil {
				t.Errorf("interactive offer overlap rejection for %s: %v", example.path, err)
			}
			unknown := strings.Replace(example.body, "profile-uuid-reused", "unknown-reason", 1)
			if err := validateLayerResponse(t, document, example.path, "get", "200", []byte(unknown)); err == nil {
				t.Errorf("%s accepts an unknown rejection reason", example.path)
			}
		}
		unset := httptest.NewRecorder()
		layerFailure(unset, layercompose.ErrGroupPriorityUnset)
		if unset.Code != http.StatusConflict || !strings.Contains(unset.Body.String(), `"cause":"group-priority-unset"`) {
			t.Fatalf("missing priority response: %d %s", unset.Code, unset.Body.String())
		}
		if err := validateLayerResponse(t, document, "/api/v1/mdm/layer-assignments", "post", "409", unset.Body.Bytes()); err != nil {
			t.Errorf("actual group priority refusal rejected: %v", err)
		}
		const priorityPath = "/api/v1/mdm/device-groups/{groupId}/layer-priority"
		for _, body := range []string{
			`{"groupId":"11111111-1111-4111-8111-111111111111","priority":null,"priorityRevision":0,"setInGit":false}`,
			`{"groupId":"11111111-1111-4111-8111-111111111111","priority":10,"priorityRevision":3,"setInGit":true}`,
		} {
			if err := validateLayerResponse(t, document, priorityPath, "get", "200", []byte(body)); err != nil {
				t.Errorf("group priority read rejected: %v; body=%s", err, body)
			}
		}
		const revisionPath = "/api/v1/mdm/layer-assignments/{assignmentId}/revisions"
		owned, moved := httptest.NewRecorder(), httptest.NewRecorder()
		layerFailure(owned, &codeownership.Conflict{Code: "code-owned", ResourceKey: "office-wifi", SourceRevision: strings.Repeat("a", 40)})
		layerFailure(moved, layercompose.ErrStaleRevision)
		for _, refusal := range []*httptest.ResponseRecorder{owned, moved} {
			if refusal.Code != http.StatusConflict {
				t.Fatalf("revision refusal: %d %s", refusal.Code, refusal.Body.String())
			}
			if err := validateLayerResponse(t, document, revisionPath, "post", "409", refusal.Body.Bytes()); err != nil {
				t.Errorf("actual revision refusal rejected: %v; body=%s", err, refusal.Body.String())
			}
		}
		if err := validateLayerResponse(t, document, priorityPath, "put", "409", owned.Body.Bytes()); err != nil {
			t.Errorf("actual refusal of a priority set in Git rejected: %v; body=%s", err, owned.Body.String())
		}
		stale := httptest.NewRecorder()
		layerFailure(stale, layercompose.ErrStalePriorityRevision)
		if stale.Code != http.StatusConflict || !strings.Contains(stale.Body.String(), `"cause":"stale-priority-revision"`) {
			t.Fatalf("stale priority response: %d %s", stale.Code, stale.Body.String())
		}
		if err := validateLayerResponse(t, document, priorityPath, "put", "409", stale.Body.Bytes()); err != nil {
			t.Errorf("actual stale priority refusal rejected: %v", err)
		}
	})
	// Both newly described operations reach writeFailure before authorization.
	// Validate their actual JSON against the generated document, not a mocked DTO.
	for _, tc := range []struct {
		name, path, method string
		request            *http.Request
	}{
		{"layer create without body", "/api/v1/mdm/layer-assignments", "post", httptest.NewRequest(http.MethodPost, "/api/v1/mdm/layer-assignments", nil)},
		{"profile list with query", "/api/v1/mdm/profiles/enrolments/{enrolmentId}", "get", httptest.NewRequest(http.MethodGet, "/api/v1/mdm/profiles/enrolments/11111111-1111-4111-8111-111111111111?unexpected=1", nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actual := httptest.NewRecorder()
			router.ServeHTTP(actual, tc.request)
			if actual.Code != http.StatusBadRequest {
				t.Fatalf("mounted response status %d: %s", actual.Code, actual.Body.String())
			}
			if err := validateLayerResponse(t, document, tc.path, tc.method, "400", actual.Body.Bytes()); err != nil {
				t.Errorf("real mounted 400 rejected: %v; body=%s", err, actual.Body.String())
			}
			var payload map[string]any
			if err := json.Unmarshal(actual.Body.Bytes(), &payload); err != nil {
				t.Fatal(err)
			}
			payload["unexpected"] = true
			junk, _ := json.Marshal(payload)
			if err := validateLayerResponse(t, document, tc.path, tc.method, "400", junk); err == nil {
				t.Error("400 schema permits unrelated response fields")
			}
			payload["error"] = "unavailable"
			delete(payload, "unexpected")
			wrongCode, _ := json.Marshal(payload)
			if err := validateLayerResponse(t, document, tc.path, tc.method, "400", wrongCode); err == nil {
				t.Error("400 schema permits error code for a different status")
			}
		})
	}

	t.Run("mounted profile list not-found failure matches generated status and schema", func(t *testing.T) {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/mdm/profiles/enrolments/11111111-1111-4111-8111-111111111111", nil)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		addOnboardingBrowserCredentials(request)
		actual := httptest.NewRecorder()
		router.ServeHTTP(actual, request)
		if actual.Code != http.StatusConflict {
			t.Fatalf("mounted profile-list ErrNotFound status %d, want 409: %s", actual.Code, actual.Body.String())
		}

		operation := document["paths"].(map[string]any)["/api/v1/mdm/profiles/enrolments/{enrolmentId}"].(map[string]any)["get"].(map[string]any)
		responses := operation["responses"].(map[string]any)
		if _, ok := responses["409"]; !ok {
			t.Fatalf("mounted profile-list ErrNotFound returns 409 invalid-state, but generated response contract is missing 409")
		}
		if _, ok := responses["404"]; ok {
			t.Errorf("profile-list generated contract advertises unsupported 404 for a path whose service ErrNotFound maps to 409")
		}
		if err := validateLayerResponse(t, document, "/api/v1/mdm/profiles/enrolments/{enrolmentId}", "get", "409", actual.Body.Bytes()); err != nil {
			t.Errorf("real mounted 409 rejected by generated response schema: %v; body=%s", err, actual.Body.String())
		}
	})
}

type profileListNotFoundService struct{ *mdmProfileServiceStub }

func (profileListNotFoundService) ListForEnrolment(context.Context, auth.Session, string) ([]profiles.Delivery, error) {
	return nil, profiles.ErrNotFound
}

type layerOpenAPIDependencies struct {
	MDMLayerAuthoringService
	MDMLayerCorrelationService
	MDMLayerControlService
}
type profileOpenAPIDependencies struct{ MDMProfileService }

func TestMDMLayerGeneratedDocumentFollowsMountedRoutes(t *testing.T) {
	t.Parallel()
	type operationContract struct{ status, id string }
	expected := map[string]map[string]operationContract{
		"/api/v1/mdm/layer-assignments":                                 {"post": {"201", "createMDMLayerAssignment"}, "get": {"200", "listMDMLayerGroupAssignments"}},
		"/api/v1/mdm/layer-assignments/{assignmentId}/revisions":        {"post": {"202", "reviseMDMLayerAssignment"}},
		"/api/v1/mdm/layer-assignments/{assignmentId}":                  {"get": {"200", "readMDMLayerAssignment"}},
		"/api/v1/mdm/layer-assignments/{assignmentId}/members":          {"get": {"200", "listMDMLayerAssignmentMembers"}},
		"/api/v1/mdm/device-groups/{groupId}/layer-priority":            {"get": {"200", "readMDMLayerGroupPriority"}, "put": {"200", "setMDMLayerGroupPriority"}},
		"/api/v1/mdm/device-groups/{groupId}/layer-priority/restore":    {"post": {"202", "restoreMDMLayerGroupPriority"}},
		"/api/v1/mdm/device-correlations/suggestions":                   {"get": {"200", "listMDMDeviceLinkSuggestions"}},
		"/api/v1/mdm/device-correlations/{deviceChannelId}/resolutions": {"post": {"200", "resolveMDMLayerDeviceCorrelation"}},
		"/api/v1/mdm/layering/composer":                                 {"get": {"200", "getMDMLayerComposer"}, "put": {"200", "setMDMLayerComposer"}},
	}
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled", true: "enabled"}[enabled], func(t *testing.T) {
			config := RouterConfig{ReleaseVersion: "test", Ready: mdmProfileOpenAPIReadiness{}, MDMProfiles: &MDMProfileRoutesConfig{Sessions: ownerEnrollmentSessionAuthorizerFunc(nil), Service: profileOpenAPIDependencies{}, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096}}
			if enabled {
				config.MDMLayer = &MDMLayerRoutesConfig{Sessions: ownerEnrollmentSessionAuthorizerFunc(nil), Authoring: layerOpenAPIDependencies{}, Correlation: layerOpenAPIDependencies{}, Control: layerOpenAPIDependencies{}, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096}
			}
			router, err := NewRouter(config)
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
			if response.Code != 200 {
				t.Fatalf("OpenAPI status %d: %s", response.Code, response.Body.String())
			}
			var document map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
				t.Fatal(err)
			}
			paths := document["paths"].(map[string]any)
			// A malformed request reaches the mounted route's boundary (400), not a phantom 404.
			probe := httptest.NewRecorder()
			router.ServeHTTP(probe, httptest.NewRequest(http.MethodPost, "/api/v1/mdm/layer-assignments", nil))
			if enabled && probe.Code != http.StatusBadRequest || !enabled && probe.Code != http.StatusNotFound {
				t.Errorf("route reachability status=%d enabled=%t", probe.Code, enabled)
			}
			for path, methods := range expected {
				entry, exists := paths[path]
				if exists != enabled {
					t.Errorf("%s present=%t enabled=%t", path, exists, enabled)
					continue
				}
				if !enabled {
					continue
				}
				operations := entry.(map[string]any)
				if len(operations) != len(methods) {
					t.Errorf("%s methods=%v want=%v", path, operations, methods)
				}
				for method, contract := range methods {
					op, ok := operations[method].(map[string]any)
					if !ok {
						t.Errorf("%s %s missing", method, path)
						continue
					}
					if op["operationId"] != contract.id {
						t.Errorf("%s %s operationId=%v want=%s", method, path, op["operationId"], contract.id)
					}
					response, ok := op["responses"].(map[string]any)[contract.status].(map[string]any)
					if !ok {
						t.Errorf("%s %s missing response %s", method, path, contract.status)
					} else if response["content"] == nil {
						t.Errorf("%s %s response %s has no JSON schema", method, path, contract.status)
					}
				}
			}
			schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
			if enabled {
				for _, name := range []string{"MDMLayerRevisionRequest"} {
					if _, ok := schemas[name].(map[string]any)["required"].([]any); !ok {
						t.Errorf("%s required must be an array", name)
					}
				}
				claim := schemas["MDMLayerCreateRequest"].(map[string]any)["properties"].(map[string]any)["claim"].(map[string]any)
				profile := claim["properties"].(map[string]any)["profile"].(map[string]any)
				for name, schema := range map[string]map[string]any{"claim": claim, "profile": profile} {
					if _, ok := schema["required"].([]any); !ok {
						t.Errorf("%s required must be an array", name)
					}
				}
			}
			for _, name := range []string{"MDMProfileDelivery", "MDMProfileRemovalResponse"} {
				if schemas[name] == nil {
					t.Errorf("missing %s", name)
				}
			}
			if raw, ok := schemas["MDMProfileDelivery"].(map[string]any); ok {
				delivery := raw["properties"].(map[string]any)
				for _, field := range []string{"layerAssignmentId", "layerRevision"} {
					if delivery[field] == nil {
						t.Errorf("delivery missing %s", field)
					}
				}
			}
			removal := schemas["MDMProfileRemovalResponse"].(map[string]any)["properties"].(map[string]any)["removal"].(map[string]any)
			variants := removal["oneOf"].([]any)
			if len(variants) != 2 {
				t.Fatalf("removal variants=%d, want direct and layer-owned", len(variants))
			}
			layerRemoval := variants[1].(map[string]any)["properties"].(map[string]any)
			for _, field := range []string{"layerAssignmentId", "layerRevision"} {
				if layerRemoval[field] == nil {
					t.Errorf("layer removal missing %s", field)
				}
			}
			listPath, ok := paths["/api/v1/mdm/profiles/enrolments/{enrolmentId}"].(map[string]any)
			if !ok {
				t.Error("profile list operation absent")
			} else {
				list := listPath["get"].(map[string]any)["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
				if list["$ref"] != "#/components/schemas/MDMProfileDeliveryList" {
					t.Errorf("profile list response schema=%v", list)
				}
			}
			items := schemas["MDMProfileDeliveryList"].(map[string]any)["properties"].(map[string]any)["deliveries"].(map[string]any)["items"].(map[string]any)
			if items["$ref"] != "#/components/schemas/MDMProfileDelivery" {
				t.Errorf("list items schema=%v", items)
			}
			upload := paths["/api/v1/mdm/profiles"].(map[string]any)["post"].(map[string]any)["responses"].(map[string]any)["202"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
			if upload["$ref"] != "#/components/schemas/MDMProfileDelivery" {
				t.Errorf("upload schema=%v", upload)
			}
		})
	}
}
