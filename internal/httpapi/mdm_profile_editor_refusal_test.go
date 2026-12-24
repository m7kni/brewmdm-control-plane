package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// mdmEditorRefusalService serves every editor save route and fails each save
// with the configured error, so the route's own failure writer is what is under
// test.
type mdmEditorRefusalService struct {
	*mdmProfileServiceStub
	saveErr error
}

func (service mdmEditorRefusalService) SetFileVaultRotationSchedule(_ context.Context, _ auth.Session, document string, months *int) (profiles.FileVaultRotationSchedule, error) {
	return profiles.FileVaultRotationSchedule{DocumentID: document, IntervalMonths: months}, service.saveErr
}
func (service mdmEditorRefusalService) PPPCEditorSchema(context.Context, auth.Session, string) (profiles.PPPCEditorSchemaResponse, error) {
	return profiles.PPPCEditorSchemaResponse{}, service.saveErr
}
func (service mdmEditorRefusalService) SavePPPCEditor(context.Context, auth.Session, profiles.PPPCEditorSaveRequest, string) (profiles.PPPCEditorSaveResponse, error) {
	return profiles.PPPCEditorSaveResponse{}, service.saveErr
}
func (service mdmEditorRefusalService) GetPPPCEditor(context.Context, auth.Session, string) (profiles.PPPCEditorDocument, error) {
	return profiles.PPPCEditorDocument{}, service.saveErr
}
func (service mdmEditorRefusalService) SystemExtensionsEditorSchema(context.Context, auth.Session, string) (profiles.SystemExtensionsEditorSchemaResponse, error) {
	return profiles.SystemExtensionsEditorSchemaResponse{}, service.saveErr
}
func (service mdmEditorRefusalService) SaveSystemExtensionsEditor(context.Context, auth.Session, profiles.SystemExtensionsEditorSaveRequest, string) (profiles.SystemExtensionsEditorSaveResponse, error) {
	return profiles.SystemExtensionsEditorSaveResponse{}, service.saveErr
}
func (service mdmEditorRefusalService) GetSystemExtensionsEditor(context.Context, auth.Session, string) (profiles.SystemExtensionsEditorDocument, error) {
	return profiles.SystemExtensionsEditorDocument{}, service.saveErr
}
func (service mdmEditorRefusalService) FileVaultAnomalies(context.Context, auth.Session, string) (profiles.FileVaultAnomalies, error) {
	return profiles.FileVaultAnomalies{}, service.saveErr
}
func (service mdmEditorRefusalService) FileVaultEditorSchema(context.Context, auth.Session, string) (map[string]any, error) {
	return nil, service.saveErr
}
func (service mdmEditorRefusalService) SaveFileVaultEditor(context.Context, auth.Session, profiles.FileVaultEditorSaveRequest, string) (profiles.FileVaultEditorSaveResponse, error) {
	return profiles.FileVaultEditorSaveResponse{}, service.saveErr
}
func (service mdmEditorRefusalService) GetFileVaultEditor(context.Context, auth.Session, string) (profiles.FileVaultEditorDocument, error) {
	return profiles.FileVaultEditorDocument{}, service.saveErr
}

func mdmEditorRefusalRouter(t *testing.T, saveErr error) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return profileSessionForRoute(), nil
	})
	service := mdmEditorRefusalService{mdmProfileServiceStub: &mdmProfileServiceStub{}, saveErr: saveErr}
	if err := MountMDMProfileRoutes(router, MDMProfileRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096, FileVaultEscrowEnabled: true}); err != nil {
		t.Fatal(err)
	}
	return router
}

// compileEditorSaveBadRequestSchema compiles the 400 contract the live
// OpenAPI document publishes for one editor save route.
func compileEditorSaveBadRequestSchema(t *testing.T, path string) *jsonschema.Schema {
	t.Helper()
	return compilePublishedResponseSchema(t, http.MethodPost, path, "400", false)
}

// compilePublishedResponseSchema compiles the schema the live OpenAPI document
// publishes for one response of one operation, behind a router that serves it
// the way production does.
func compilePublishedResponseSchema(t *testing.T, method, path, status string, resolution bool) *jsonschema.Schema {
	t.Helper()
	service := mdmEditorRefusalService{mdmProfileServiceStub: &mdmProfileServiceStub{}}
	config := &MDMProfileRoutesConfig{Sessions: ownerLogSessions{}, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096, FileVaultEscrowEnabled: true}
	if resolution {
		config.FileVaultPool = unreachableFileVaultPool(t)
	}
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "test-release", Ready: endpointLogStreamOpenAPIReadiness{},
		MDMProfiles: config,
	})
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
	pathItem, ok := document["paths"].(map[string]any)[path].(map[string]any)
	if !ok {
		t.Fatalf("%s is not published", path)
	}
	operation, ok := pathItem[strings.ToLower(method)].(map[string]any)
	if !ok {
		t.Fatalf("%s publishes no %s", path, method)
	}
	published, ok := operation["responses"].(map[string]any)[status].(map[string]any)
	if !ok {
		t.Fatalf("%s %s publishes no %s response", method, path, status)
	}
	content, ok := published["content"].(map[string]any)
	if !ok {
		t.Fatalf("%s %s %s publishes no body schema", method, path, status)
	}
	root := content["application/json"].(map[string]any)["schema"]
	encoded, err := json.Marshal(map[string]any{"components": document["components"], "allOf": []any{root}})
	if err != nil {
		t.Fatal(err)
	}
	var decoded any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err := compiler.AddResource("https://example.test/editor-response", decoded); err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile("https://example.test/editor-response")
	if err != nil {
		t.Fatal(err)
	}
	return compiled
}

// The actual 400 a raw-key or supervision refusal produces through each editor
// save route must satisfy that route's published 400, which is closed.
func TestMDMProfileEditorSaveRefusalsMatchPublishedContract(t *testing.T) {
	t.Parallel()
	const enrolment = "33333333-3333-4333-8333-333333333333"
	routes := map[string]string{
		"pppc":      "/api/v1/mdm/profile-editors/pppc",
		"sysext":    "/api/v1/mdm/profile-editors/sysext",
		"filevault": "/api/v1/mdm/profile-editors/filevault",
	}
	refusals := map[string]struct {
		err       error
		cause     string
		parameter string
		payload   string
		replaced  string
	}{
		"unavailable on platform": {&profiles.ErrRefusedKey{Payload: "com.apple.wifi.managed", Key: "CaptiveBypass", Cause: profiles.KeyRefusalUnavailableOnPlatform, Err: mdmschema.ErrUnavailableOnPlatform}, "unavailable-on-platform", "CaptiveBypass", "com.apple.wifi.managed", ""},
		"removed with successor":  {&profiles.ErrRefusedKey{Payload: "com.apple.applicationaccess", Key: "allowRapidSecurityResponseRemoval", Cause: profiles.KeyRefusalRemovedAtOS, Replacement: "com.apple.configuration.softwareupdate.settings", Err: mdmschema.ErrRemovedAtOS}, "removed-at-os", "allowRapidSecurityResponseRemoval", "com.apple.applicationaccess", "com.apple.configuration.softwareupdate.settings"},
		"removed payload":         {&profiles.ErrRefusedKey{Payload: "com.apple.SoftwareUpdate", Cause: profiles.KeyRefusalRemovedAtOS, Err: mdmschema.ErrRemovedAtOS}, "removed-at-os", "com.apple.SoftwareUpdate", "com.apple.SoftwareUpdate", ""},
		"unknown key":             {&profiles.ErrRefusedKey{Payload: "com.apple.MCX", Key: "com.apple.EnergySaver.desktop.ACPower-ProfileNumber", Cause: profiles.KeyRefusalUnknownKey, Err: mdmschema.ErrUnknownKey}, "unknown-key", "com.apple.EnergySaver.desktop.ACPower-ProfileNumber", "com.apple.MCX", ""},
		"supervised key":          {&profiles.ErrSupervisedKey{Payload: "com.apple.applicationaccess", Key: "allowAppInstallation", Err: mdmschema.ErrSupervisionRequired}, "requires-supervision", "allowAppInstallation", "com.apple.applicationaccess", ""},
		"supervised payload":      {&profiles.ErrSupervisedKey{Payload: "com.apple.app.lock", Err: mdmschema.ErrSupervisionRequired}, "requires-supervision", "com.apple.app.lock", "com.apple.app.lock", ""},
		"unknown supervision":     {&profiles.ErrSupervisedKey{Payload: "com.apple.applicationaccess", Key: "allowAirDrop", Err: mdmschema.ErrKnownSupervisionRequired}, "requires-known-supervision", "allowAirDrop", "com.apple.applicationaccess", ""},
	}
	for routeName, path := range routes {
		compiled := compileEditorSaveBadRequestSchema(t, path)
		for name, refusal := range refusals {
			t.Run(routeName+"/"+name, func(t *testing.T) {
				body := `{"enrolmentId":"` + enrolment + `","displayName":"Editor","profileIdentifier":"com.example.editor","payload":{}}`
				request := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("Origin", ownerEnrollmentTestOrigin)
				request.Header.Set("Sec-Fetch-Site", "same-origin")
				request.Header.Set("Sec-Fetch-Mode", "cors")
				request.Header.Set("Idempotency-Key", "0123456789abcdef")
				addOnboardingBrowserCredentials(request)
				response := httptest.NewRecorder()
				mdmEditorRefusalRouter(t, refusal.err).ServeHTTP(response, request)
				var value map[string]any
				if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
					t.Fatalf("%d %s: %v", response.Code, response.Body, err)
				}
				if response.Code != http.StatusBadRequest || value["error"] != "invalid-request" || value["cause"] != refusal.cause || value["parameter"] != refusal.parameter || value["payloadType"] != refusal.payload {
					t.Fatalf("response %d %s", response.Code, response.Body)
				}
				if refusal.replaced == "" {
					if _, present := value["replacement"]; present {
						t.Fatalf("replacement present without a successor: %s", response.Body)
					}
				} else if value["replacement"] != refusal.replaced {
					t.Fatalf("replacement missing: %s", response.Body)
				}
				if err := compiled.Validate(value); err != nil {
					t.Fatalf("actual refusal %s violates the published contract: %v", response.Body, err)
				}
				mutations := map[string]func(map[string]any){
					"unknown property":        func(m map[string]any) { m["diagnostic"] = "internal" },
					"wrong error":             func(m map[string]any) { m["error"] = "unavailable" },
					"missing request id":      func(m map[string]any) { delete(m, "requestId") },
					"missing retryable":       func(m map[string]any) { delete(m, "retryable") },
					"missing cause":           func(m map[string]any) { delete(m, "cause") },
					"missing payload type":    func(m map[string]any) { delete(m, "payloadType") },
					"payload type wrong type": func(m map[string]any) { m["payloadType"] = 7 },
					"payload type empty":      func(m map[string]any) { m["payloadType"] = "" },
					"payload type null":       func(m map[string]any) { m["payloadType"] = nil },
					"replacement wrong type":  func(m map[string]any) { m["replacement"] = 7 },
					"replacement empty":       func(m map[string]any) { m["replacement"] = "" },
					"replacement on other cause": func(m map[string]any) {
						m["replacement"] = "com.apple.configuration.softwareupdate.settings"
						if m["cause"] == "removed-at-os" {
							m["cause"] = "unknown-key"
						}
					},
					"payload type on an ordinary cause": func(m map[string]any) { m["cause"] = "The request could not be validated." },
				}
				for name, mutate := range mutations {
					altered := make(map[string]any, len(value))
					for key, item := range value {
						altered[key] = item
					}
					mutate(altered)
					if compiled.Validate(altered) == nil {
						t.Errorf("contract accepted %s mutation of %s", name, response.Body)
					}
				}
			})
		}
	}
}
