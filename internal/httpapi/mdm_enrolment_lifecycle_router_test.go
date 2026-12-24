package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestMDMEnrolmentLifecycleRouterAndOpenAPIAgree(t *testing.T) {
	t.Parallel()
	for _, enabled := range []bool{false, true} {
		config := RouterConfig{ReleaseVersion: "test", Ready: mdmDeclarationRouterReady{}}
		if enabled {
			config.MDMEnrolmentLifecycle = &MDMEnrolmentLifecycleRoutesConfig{ExpectedOrigin: ownerEnrollmentTestOrigin, Service: &lifecycleRouteService{}, Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
				return auth.Session{}, auth.ErrSessionUnavailable
			})}
		}
		router, err := NewRouter(config)
		if err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
		if response.Code != http.StatusOK {
			t.Fatalf("OpenAPI status=%d", response.Code)
		}
		var document map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
			t.Fatal(err)
		}
		paths := document["paths"].(map[string]any)
		for _, operation := range []struct{ path, body string }{
			{"/api/v1/mdm/enrolment-profiles", `{"platform":"macOS"}`},
			{"/api/v1/mdm/enrolment-identity-renewals", `{"enrolmentId":"22222222-2222-4222-8222-222222222222","targetProtocol":"acme","expectedIdentity":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`},
			{"/api/v1/mdm/enrolment-retirements", `{"enrolmentId":"22222222-2222-4222-8222-222222222222"}`},
			{"/api/v1/mdm/enrolment-channel-releases", `{"enrolmentId":"22222222-2222-4222-8222-222222222222"}`},
		} {
			request := ownerEnrollmentRequest(http.MethodPost, operation.path, operation.body, nil, nil)
			request.Header.Set("Idempotency-Key", "synthetic-router-key-0001")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			want := http.StatusNotFound
			if enabled {
				want = http.StatusUnauthorized
			}
			if response.Code != want {
				t.Errorf("enabled=%t route=%s status=%d want=%d", enabled, operation.path, response.Code, want)
			}
			path, exists := paths[operation.path]
			if exists != enabled {
				t.Errorf("enabled=%t documented=%t path=%s", enabled, exists, operation.path)
				continue
			}
			if enabled {
				post := path.(map[string]any)["post"].(map[string]any)
				responses := post["responses"].(map[string]any)
				for _, status := range []string{"200", "400", "401", "403", "409", "503"} {
					if responses[status] == nil {
						t.Errorf("missing status %s", status)
					}
				}
				if operation.path == "/api/v1/mdm/enrolment-profiles" && responses["201"] == nil {
					t.Error("first profile delivery lacks distinct 201 contract")
				}
				if operation.path == "/api/v1/mdm/enrolment-profiles" {
					schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
					for _, name := range []string{"MDMEnrolmentProfileRequest", "MDMEnrolmentProfileIssued", "MDMEnrolmentProfileReplay"} {
						schema := schemas[name].(map[string]any)
						platform, _ := schema["properties"].(map[string]any)["platform"].(map[string]any)
						required, _ := schema["required"].([]any)
						named := false
						for _, field := range required {
							named = named || field == "platform"
						}
						allowed, _ := platform["enum"].([]any)
						if !named || !slices.Equal(allowed, []any{"macOS", "iOS", "tvOS", "visionOS"}) {
							t.Errorf("%s does not require a named platform with a downloadable profile: %v", name, schema)
						}
					}
				}
			}
		}
	}
}

func TestMDMEnrolmentLifecycleOpenAPIClosesSecretReplayAndRetirement(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"schemas": map[string]any{}, "securitySchemes": map[string]any{}}}
	addMDMEnrolmentLifecycleOpenAPI(document)
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	for _, name := range []string{"MDMEnrolmentProfileRequest", "MDMEnrolmentProfileReceipt", "MDMEnrolmentProfileIssued", "MDMEnrolmentProfileReplay", "MDMEnrolmentRetirementRequest", "MDMEnrolmentRetirementReceipt", "MDMEnrolmentRetirementResponse"} {
		if schemas[name].(map[string]any)["additionalProperties"] != false {
			t.Errorf("open schema: %s", name)
		}
	}
	properties := func(name string) map[string]any { return schemas[name].(map[string]any)["properties"].(map[string]any) }
	if properties("MDMEnrolmentProfileReplay")["profile"].(map[string]any)["type"] != "null" {
		t.Fatal("replay advertises recoverable profile")
	}
	if properties("MDMEnrolmentRetirementReceipt")["identityDisposition"].(map[string]any)["const"] != "retired-enrolment-denied" {
		t.Fatal("retirement advertises revocation")
	}
	for _, path := range document["paths"].(map[string]any) {
		operation := path.(map[string]any)["post"].(map[string]any)
		parameters := operation["parameters"].([]map[string]any)
		for _, name := range []string{"X-CSRF-Token", "Idempotency-Key", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode"} {
			if !openAPIParameterRequired(parameters, name, "header") {
				t.Errorf("missing browser header %s", name)
			}
		}
		for _, raw := range operation["responses"].(map[string]any) {
			if raw.(map[string]any)["headers"].(map[string]any)["Cache-Control"].(map[string]any)["schema"].(map[string]any)["const"] != "no-store" {
				t.Fatal("cacheable lifecycle response")
			}
		}
	}
}
