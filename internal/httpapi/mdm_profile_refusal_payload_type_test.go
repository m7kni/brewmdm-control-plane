package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// BMC-0435: `payloadType` in a typed profile refusal is drawn from the generated
// profile payload types. These tests send hostile payload types (an unknown
// Apple-namespace name, a vendor name, a very long name, control, bidirectional
// and invisible characters) through the real profile validator and the real
// route writers, and assert the 400 either omits `payloadType` or names a
// generated type.

func generatedProfilePayloadTypeSet() map[string]bool {
	set := map[string]bool{}
	for _, item := range mdmschema.Items {
		if item.Family == mdmschema.FamilyProfile {
			set[item.Name] = true
		}
	}
	return set
}

func hostileRefusalPayloadTypes() map[string]string {
	return map[string]string{
		"unknown apple type":     "com.apple.NoSuchPayloadEver",
		"upper-case generated":   "COM.APPLE.MCX",
		"very long apple type":   "com.apple." + strings.Repeat("a", 5000),
		"apple bidi override":    "com.apple.x\u202eexe.fdp",
		"apple bidi isolate":     "com.apple.\u2066x\u2069",
		"apple zero width":       "com.apple.x\u200b",
		"apple escape control":   "com.apple.x\x1b[31m",
		"apple newline":          "com.apple.x\nsecond line",
		"vendor type":            "com.vendor.Thing",
		"very long vendor type":  "com.vendor." + strings.Repeat("v", 5000),
		"vendor bidi override":   "com.vendor.x\u202eexe.fdp",
		"vendor control":         "org.example.x\x1b\x07",
		"almost FileVault":       "com.apple.MCX.FileVault2\u200b",
		"generated plus suffix":  "com.apple.applicationaccess.extra",
		"generated plus newline": "com.apple.applicationaccess\n",
	}
}

func hostileRefusalProfile(t *testing.T, payloadTypes []string, keys map[string]any) []byte {
	t.Helper()
	content := make([]any, 0, len(payloadTypes))
	for index, payloadType := range payloadTypes {
		payload := map[string]any{"PayloadType": payloadType, "PayloadVersion": 1, "PayloadIdentifier": fmt.Sprintf("com.example.refused.%d", index), "PayloadUUID": fmt.Sprintf("bbbbbbbb-bbbb-4bbb-8bbb-%012d", index)}
		for key, value := range keys {
			payload[key] = value
		}
		content = append(content, payload)
	}
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.profile", "PayloadUUID": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		"PayloadContent": content,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// mdmValidatingProfileService runs the real profile validator on the uploaded
// bytes, so the error the route writer receives is the one production produces.
type mdmValidatingProfileService struct {
	*mdmProfileServiceStub
	validator *profiles.Validator
	target    mdmschema.Target
}

func (service mdmValidatingProfileService) Upload(ctx context.Context, session auth.Session, enrolmentID string, raw []byte, key string) (profiles.Delivery, error) {
	if _, err := service.validator.Validate(raw, service.target); err != nil {
		return profiles.Delivery{}, err
	}
	return service.mdmProfileServiceStub.Upload(ctx, session, enrolmentID, raw, key)
}

func mdmValidatingUploadRouter(t *testing.T, service mdmValidatingProfileService) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return profileSessionForRoute(), nil
	})
	if err := MountMDMProfileRoutes(router, MDMProfileRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	return router
}

func decodeRefusalBody(t *testing.T, response *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
		t.Fatalf("%d %.200s: %v", response.Code, response.Body, err)
	}
	return value
}

// payloadTypeIsBounded fails unless the body omits `payloadType` or names a
// generated profile payload type.
func payloadTypeIsBounded(t *testing.T, label string, body map[string]any, generated map[string]bool) (named bool) {
	t.Helper()
	value, present := body["payloadType"]
	if !present {
		return false
	}
	text, isText := value.(string)
	if !isText || !generated[text] {
		t.Errorf("%s: payloadType %.120q is not a generated profile payload type", label, fmt.Sprint(value))
		return true
	}
	return true
}

func editorSaveRefusal(t *testing.T, path string, refusal error) *httptest.ResponseRecorder {
	t.Helper()
	body := `{"enrolmentId":"33333333-3333-4333-8333-333333333333","displayName":"Editor","profileIdentifier":"com.example.editor","payload":{}}`
	request := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", "0123456789abcdef")
	addOnboardingBrowserCredentials(request)
	response := httptest.NewRecorder()
	mdmEditorRefusalRouter(t, refusal).ServeHTTP(response, request)
	return response
}

func TestProfileRefusalPayloadTypeIsAlwaysAGeneratedNameOnEveryRoute(t *testing.T) {
	t.Parallel()
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	generated := generatedProfilePayloadTypeSet()
	targets := map[string]mdmschema.Target{
		// A profile-enrolled iPhone reaches the supervision refusal; a supervised
		// Mac reaches the unknown-key and platform refusals.
		"profile-enrolled iPhone": {OS: "iOS", OSVersion: "26.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "device", Scope: "system", SupervisionKnown: true},
		"supervised Mac":          {OS: "macOS", OSVersion: "26.4", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true},
	}
	keySets := []map[string]any{{"allowAppInstallation": false}, {"NoSuchKeyAnywhere": true}, {"Services.\u202eTeam": true}}

	uploadSchema := compileProfileUploadBadRequestSchema(t)
	editorPaths := map[string]string{"pppc": "/api/v1/mdm/profile-editors/pppc", "sysext": "/api/v1/mdm/profile-editors/sysext", "filevault": "/api/v1/mdm/profile-editors/filevault"}
	editorSchemas := map[string]*jsonschema.Schema{}
	for name, path := range editorPaths {
		editorSchemas[name] = compileEditorSaveBadRequestSchema(t, path)
	}

	type profileCase struct {
		name         string
		raw          []byte
		hostileAlone bool // no generated payload in the profile: nothing may be named
	}
	for targetName, target := range targets {
		var cases []profileCase
		for typeName, hostile := range hostileRefusalPayloadTypes() {
			for index, keys := range keySets {
				cases = append(cases,
					profileCase{fmt.Sprintf("%s/%s/keys %d", targetName, typeName, index), hostileRefusalProfile(t, []string{hostile}, keys), true},
					profileCase{fmt.Sprintf("%s/%s beside generated/keys %d", targetName, typeName, index), hostileRefusalProfile(t, []string{"com.apple.applicationaccess", hostile}, keys), false},
				)
			}
		}
		// Controls: a hostile key under a generated type is refused with the
		// generated type named, so the assertions can observe a typed refusal.
		controls := []profileCase{
			{targetName + "/control unknown key", hostileRefusalProfile(t, []string{"com.apple.MCX"}, map[string]any{"Services.\u202eTeam": 1}), false},
			{targetName + "/control supervised key", hostileRefusalProfile(t, []string{"com.apple.applicationaccess"}, map[string]any{"allowAppInstallation": false}), false},
		}
		namedControls := 0

		service := mdmValidatingProfileService{mdmProfileServiceStub: &mdmProfileServiceStub{}, validator: validator, target: target}
		router := mdmValidatingUploadRouter(t, service)
		for _, test := range append(cases, controls...) {
			isControl := strings.Contains(test.name, "/control ")
			_, refusal := validator.Validate(test.raw, target)
			// Upload route: the real service error reaches the route writer.
			request := mdmProfileUploadRequest(test.raw)
			addOnboardingBrowserCredentials(request)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if refusal != nil && response.Code != http.StatusBadRequest {
				t.Fatalf("upload %s: validator refused (%v) but the route answered %d", test.name, refusal, response.Code)
			}
			if response.Code == http.StatusBadRequest {
				body := decodeRefusalBody(t, response)
				named := payloadTypeIsBounded(t, "upload "+test.name, body, generated)
				if named && test.hostileAlone {
					t.Errorf("upload %s: a profile with no generated payload type names %v", test.name, body["payloadType"])
				}
				if isControl && named {
					namedControls++
				}
				if err := uploadSchema.Validate(body); err != nil {
					t.Errorf("upload %s: body %.300s violates the published 400: %v", test.name, response.Body, err)
				}
			}
			// Editor save routes: the real validator's error for the same bytes.
			if refusal == nil {
				continue
			}
			for editor, path := range editorPaths {
				response := editorSaveRefusal(t, path, refusal)
				if response.Code != http.StatusBadRequest {
					t.Fatalf("%s %s: validator refused (%v) but the route answered %d", editor, test.name, refusal, response.Code)
				}
				body := decodeRefusalBody(t, response)
				named := payloadTypeIsBounded(t, editor+" "+test.name, body, generated)
				if named && test.hostileAlone {
					t.Errorf("%s %s: a profile with no generated payload type names %v", editor, test.name, body["payloadType"])
				}
				if err := editorSchemas[editor].Validate(body); err != nil {
					t.Errorf("%s %s: body %.300s violates the published 400: %v", editor, test.name, response.Body, err)
				}
			}
		}
		if namedControls == 0 {
			t.Errorf("%s: no control refusal named a payload type, so the assertions observed nothing", targetName)
		}
	}
}

// The raw FileVault upload refusal echoes a constant from the service switch,
// never text from the profile, whatever the profile carries.
func TestProfileFileVaultPayloadRefusalEchoesOnlyTheRefusedTypeConstants(t *testing.T) {
	t.Parallel()
	for _, payloadType := range []string{"com.apple.security.FDERecoveryKeyEscrow", "com.apple.security.FDERecoveryRedirect", "com.apple.MCX.FileVault2"} {
		response := httptest.NewRecorder()
		(mdmProfileRoutes{}).writeFailure(response, &profiles.ErrRefusedPayloadType{PayloadType: payloadType})
		body := decodeRefusalBody(t, response)
		if response.Code != http.StatusBadRequest || body["payloadType"] != payloadType || !generatedProfilePayloadTypeSet()[payloadType] {
			t.Errorf("%s: %d %s", payloadType, response.Code, response.Body)
		}
	}
}
