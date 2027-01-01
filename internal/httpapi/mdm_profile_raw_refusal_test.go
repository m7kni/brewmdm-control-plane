package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/custompref"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// rawUploadService sends the upload through the real profile service. Its store
// is empty: the refusals under test happen before any store call.
type rawUploadService struct {
	*mdmProfileServiceStub
	real *profiles.Service
}

func (service rawUploadService) Upload(ctx context.Context, session auth.Session, enrolmentID string, raw []byte, key string) (profiles.Delivery, error) {
	return service.real.Upload(ctx, session, enrolmentID, raw, key)
}

// rawUploadRefusal uploads the profile through the mounted route and returns the
// 400 body after checking it against the published contract.
func rawUploadRefusal(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	service, err := profiles.NewService(struct{ profiles.Store }{}, validator)
	if err != nil {
		t.Fatal(err)
	}
	// A profile the service does not refuse reaches the empty store.
	defer func() {
		if recovered := recover(); recovered != nil {
			t.Fatalf("the upload was not refused: %v", recovered)
		}
	}()
	request := mdmProfileUploadRequest(raw)
	addOnboardingBrowserCredentials(request)
	response := httptest.NewRecorder()
	router := chi.NewRouter()
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return profileSessionForRoute(), nil
	})
	if err := MountMDMProfileRoutes(router, MDMProfileRoutesConfig{Sessions: sessions, Service: rawUploadService{&mdmProfileServiceStub{}, service}, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", response.Code, response.Body)
	}
	body := decodeRefusalBody(t, response)
	contract := compileProfileUploadBadRequestSchema(t)
	if err := contract.Validate(body); err != nil {
		t.Errorf("body %s violates the published 400: %v", response.Body, err)
	}
	altered := map[string]any{"diagnostic": "internal"}
	for key, value := range body {
		altered[key] = value
	}
	if contract.Validate(altered) == nil {
		t.Errorf("the published 400 accepts an unknown member beside %s", response.Body)
	}
	return body
}

func wantRefusal(t *testing.T, body map[string]any, want map[string]string) {
	t.Helper()
	for key, value := range want {
		if got, _ := body[key].(string); got != value {
			encoded, _ := json.Marshal(body)
			t.Errorf("%s = %q, want %q in %s", key, got, value, encoded)
		}
	}
}

// PayloadEnabled is an envelope key of vendor profiles. True is accepted, and
// anything else is refused by name, because Apple documents no effect for it.
func TestMDMProfileUploadNamesPayloadEnabled(t *testing.T) {
	t.Parallel()
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	target := mdmschema.Target{OS: "macOS", OSVersion: "26.4", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true}
	settings := func(enabled any) []byte {
		return hostileRefusalProfile(t, []string{"com.apple.applicationaccess"}, map[string]any{"allowCamera": true, "PayloadEnabled": enabled})
	}
	request := mdmProfileUploadRequest(settings(true))
	addOnboardingBrowserCredentials(request)
	response := httptest.NewRecorder()
	mdmValidatingUploadRouter(t, mdmValidatingProfileService{&mdmProfileServiceStub{}, validator, target}).ServeHTTP(response, request)
	if response.Code != http.StatusAccepted {
		t.Errorf("true: status=%d body=%s", response.Code, response.Body)
	}
	for name, enabled := range map[string]any{"false": false, "text": "true"} {
		t.Run(name, func(t *testing.T) {
			wantRefusal(t, rawUploadRefusal(t, settings(enabled)), map[string]string{
				"error": "invalid-request", "cause": "payload-enabled-not-true", "parameter": "PayloadEnabled", "payloadType": "com.apple.applicationaccess",
			})
		})
	}
	// A type outside Apple's schema is text from the file, so it is not echoed.
	t.Run("third-party payload", func(t *testing.T) {
		body := rawUploadRefusal(t, hostileRefusalProfile(t, []string{"com.example.vendor"}, map[string]any{"Mode": "example", "PayloadEnabled": false}))
		wantRefusal(t, body, map[string]string{"cause": "payload-enabled-not-true", "parameter": "PayloadEnabled"})
		if _, named := body["payloadType"]; named {
			t.Errorf("the third-party payload type is echoed: %v", body)
		}
	})
}

// The patcher's preference domains belong to the App Auto-Patch settings. An
// upload that carries one is refused with the domain, the field that holds it
// and where to make the change instead.
func TestMDMProfileUploadSendsPatcherSettingsToTheirPage(t *testing.T) {
	t.Parallel()
	settings := map[string]any{"IgnoredLabels": []any{"*"}}
	managed := func(domain string) map[string]any {
		return map[string]any{"PayloadContent": map[string]any{domain: map[string]any{"Forced": []any{map[string]any{"mcx_preference_settings": settings}}}}}
	}
	for name, tc := range map[string]struct {
		payloadType, field, domain string
		keys                       map[string]any
	}{
		"payload type":        {"xyz.techitout.appAutoPatch", "PayloadType", "xyz.techitout.appAutoPatch", settings},
		"label layer":         {"XYZ.techitout.appAutoPatch.labels.finance", "PayloadType", "xyz.techitout.appAutoPatch", settings},
		"other patcher":       {"com.gilburns.patcher", "PayloadType", "com.gilburns.patcher", settings},
		"managed preferences": {"com.apple.ManagedClient.preferences", "PayloadContent", "xyz.techitout.appAutoPatch", managed("xyz.techitout.appAutoPatch")},
	} {
		t.Run(name, func(t *testing.T) {
			wantRefusal(t, rawUploadRefusal(t, hostileRefusalProfile(t, []string{tc.payloadType}, tc.keys)), map[string]string{
				"error": "invalid-request", "cause": "reserved-patcher-domain", "parameter": tc.field, "domain": tc.domain,
				"guidance": "Open Software > Third-Party-Patcher to change App Auto-Patch settings.",
			})
		})
	}
}

// The custom preference route names the same refusal, on its domain field.
func TestCustomPreferenceRouteSendsPatcherSettingsToTheirPage(t *testing.T) {
	t.Parallel()
	validator, err := custompref.New()
	if err != nil {
		t.Fatal(err)
	}
	service := &customPreferenceServiceStub{mdmProfileServiceStub: &mdmProfileServiceStub{}, err: &wrapped{inner: validator.ValidateDomain("xyz.techitout.appAutoPatch")}}
	response := httptest.NewRecorder()
	customPreferenceRouter(t, service).ServeHTTP(response, customPreferenceRequest(customPreferenceBody))
	body := decodeRefusalBody(t, response)
	wantRefusal(t, body, map[string]string{
		"cause": "reserved-patcher-domain", "parameter": "domain", "domain": "xyz.techitout.appAutoPatch",
		"guidance": "Open Software > Third-Party-Patcher to change App Auto-Patch settings.",
	})
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"securitySchemes": map[string]any{}, "schemas": map[string]any{}}}
	addMDMProfileUploadOpenAPI(document)
	addMDMCustomPreferenceOpenAPI(document)
	published := document["paths"].(map[string]any)["/api/v1/mdm/profile-editors/custom-preferences"].(map[string]any)["post"].(map[string]any)["responses"].(map[string]any)["400"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"]
	encoded, err := json.Marshal(map[string]any{"components": document["components"], "allOf": []any{published}})
	if err != nil {
		t.Fatal(err)
	}
	var decoded any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource("https://example.test/custom-preference-refusal", decoded); err != nil {
		t.Fatal(err)
	}
	contract, err := compiler.Compile("https://example.test/custom-preference-refusal")
	if err != nil {
		t.Fatal(err)
	}
	if err := contract.Validate(body); err != nil {
		t.Errorf("body %s violates the published 400: %v", response.Body, err)
	}
}
