package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func refusalParameterLimitFromFile(t *testing.T) int {
	t.Helper()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	return int(limits.ProfileRefusalParameterCharacters) // #nosec G115 -- the limits authority rejects values at or above MaxInt32.
}

// hostileRefusalKeys are key paths a profile can carry in a dictionary key (a
// team or bundle identifier, for one) that a refusal must never echo.
func hostileRefusalKeys(t *testing.T) map[string]string {
	t.Helper()
	limit := refusalParameterLimitFromFile(t)
	return map[string]string{
		"very long":              "Services." + strings.Repeat("TeamIdentifier.", 400),
		"one over the bound":     "a" + strings.Repeat("b", limit),
		"control characters":     "Services.Team\x00\x1b[31mID",
		"newline":                "Services.Team\nID",
		"carriage return":        "Services.Team\rID",
		"right-to-left override": "Services.Team\u202eexe.fdp",
		"bidi isolate":           "Services.\u2066Team\u2069ID",
		"zero-width":             "Services.Team\u200bID",
		"space":                  "Services.Team ID",
		"non-ASCII letter":       "Services.Te\u0430m",
		"leading digit":          "9Services.Team",
		"leading dot":            ".Services.Team",
		"slash":                  "Services/Team",
		"quote and markup":       `Services."<b>Team</b>"`,
	}
}

func TestBoundedRefusalParameterKeepsOnlyShortSafeKeyPaths(t *testing.T) {
	t.Parallel()
	limit := refusalParameterLimitFromFile(t)
	for _, safe := range []string{
		"allowAirDrop", "Services.SystemPolicyAllFiles.Authorization", "com.apple.EnergySaver.desktop.ACPower-ProfileNumber", "A", "a_b-c.d9",
		"a" + strings.Repeat("b", limit-1),
	} {
		if got := boundedRefusalParameter(safe); got != safe {
			t.Errorf("boundedRefusalParameter(%q) = %q, want it kept", safe, got)
		}
	}
	if got := boundedRefusalParameter(""); got != "" {
		t.Errorf("empty path = %q", got)
	}
	for name, hostile := range hostileRefusalKeys(t) {
		if got := boundedRefusalParameter(hostile); got != "" {
			t.Errorf("%s: boundedRefusalParameter kept %d characters, want it omitted, never cut down", name, len(got))
		}
	}
}

func refusalBodyFromUpload(t *testing.T, refusal error) (int, map[string]any, string) {
	t.Helper()
	router := mdmProfileTestRouter(t, &mdmProfileServiceStub{uploadErr: refusal})
	request := mdmProfileUploadRequest([]byte("profile"))
	addOnboardingBrowserCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	var value map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
		t.Fatalf("%d %s: %v", response.Code, response.Body, err)
	}
	return response.Code, value, response.Body.String()
}

func refusalBodyFromEditorSave(t *testing.T, path string, refusal error) (int, map[string]any, string) {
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
	var value map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
		t.Fatalf("%d %s: %v", response.Code, response.Body, err)
	}
	return response.Code, value, response.Body.String()
}

// A key path out of the uploaded profile reaches the typed refusal as the
// refused key. On the upload route and on every generated-profile editor save
// route the 400 must omit `parameter` for a hostile path (still naming the
// cause and the payload type), echo a safe path unchanged, and satisfy the
// published schema either way.
func TestTypedRefusalParameterIsBoundedOnUploadAndEditorRoutes(t *testing.T) {
	t.Parallel()
	limit := refusalParameterLimitFromFile(t)
	type route struct {
		name     string
		send     func(*testing.T, error) (int, map[string]any, string)
		validate func(any) error
	}
	uploadSchema := compileProfileUploadBadRequestSchema(t)
	routes := []route{{"upload", func(t *testing.T, err error) (int, map[string]any, string) { return refusalBodyFromUpload(t, err) }, uploadSchema.Validate}}
	for name, path := range map[string]string{"pppc": "/api/v1/mdm/profile-editors/pppc", "sysext": "/api/v1/mdm/profile-editors/sysext", "filevault": "/api/v1/mdm/profile-editors/filevault"} {
		path := path
		routes = append(routes, route{name, func(t *testing.T, err error) (int, map[string]any, string) {
			return refusalBodyFromEditorSave(t, path, err)
		}, compileEditorSaveBadRequestSchema(t, path).Validate})
	}
	refusals := map[string]func(key string) error{
		"unknown key": func(key string) error {
			return &profiles.ErrRefusedKey{Payload: "com.apple.TCC.configuration-profile-policy", Key: key, Cause: profiles.KeyRefusalUnknownKey, Err: mdmschema.ErrUnknownKey}
		},
		"removed at os": func(key string) error {
			return &profiles.ErrRefusedKey{Payload: "com.apple.applicationaccess", Key: key, Cause: profiles.KeyRefusalRemovedAtOS, Replacement: "com.apple.configuration.softwareupdate.settings", Err: mdmschema.ErrRemovedAtOS}
		},
		"unavailable on platform": func(key string) error {
			return &profiles.ErrRefusedKey{Payload: "com.apple.wifi.managed", Key: key, Cause: profiles.KeyRefusalUnavailableOnPlatform, Err: mdmschema.ErrUnavailableOnPlatform}
		},
		"requires supervision": func(key string) error {
			return &profiles.ErrSupervisedKey{Payload: "com.apple.applicationaccess", Key: key, Err: mdmschema.ErrSupervisionRequired}
		},
		"requires known supervision": func(key string) error {
			return &profiles.ErrSupervisedKey{Payload: "com.apple.applicationaccess", Key: key, Err: mdmschema.ErrKnownSupervisionRequired}
		},
	}
	for _, route := range routes {
		for refusalName, refusal := range refusals {
			for keyName, key := range hostileRefusalKeys(t) {
				t.Run(route.name+"/"+refusalName+"/"+keyName, func(t *testing.T) {
					status, value, raw := route.send(t, refusal(key))
					if status != http.StatusBadRequest || value["error"] != "invalid-request" || value["cause"] == nil || value["payloadType"] == nil {
						t.Fatalf("response %d %s", status, raw)
					}
					if parameter, present := value["parameter"]; present {
						t.Fatalf("hostile key path echoed as parameter (%d characters): %.80q", len(parameter.(string)), parameter)
					}
					if len(raw) > 2048 || strings.ContainsAny(raw, "\x00\x1b\u202e\u2066\u200b") {
						t.Fatalf("hostile key reached the body: %.200q", raw)
					}
					if err := route.validate(value); err != nil {
						t.Fatalf("refusal %s violates the published contract: %v", raw, err)
					}
				})
			}
			t.Run(route.name+"/"+refusalName+"/safe", func(t *testing.T) {
				for _, safe := range []string{"Services.SystemPolicyAllFiles.Authorization", "a" + strings.Repeat("b", limit-1)} {
					status, value, raw := route.send(t, refusal(safe))
					if status != http.StatusBadRequest || value["parameter"] != safe {
						t.Fatalf("safe key %.60q not echoed: %d %.200s", safe, status, raw)
					}
					if err := route.validate(value); err != nil {
						t.Fatalf("refusal violates the published contract: %v", err)
					}
				}
			})
			t.Run(route.name+"/"+refusalName+"/schema rejects", func(t *testing.T) {
				_, value, raw := route.send(t, refusal("allowAirDrop"))
				for keyName, key := range hostileRefusalKeys(t) {
					altered := make(map[string]any, len(value))
					for member, item := range value {
						altered[member] = item
					}
					altered["parameter"] = key
					if route.validate(altered) == nil {
						t.Errorf("published schema accepted a %s parameter in %s", keyName, raw)
					}
				}
				// parameter is optional: the writer omits an unsafe path.
				delete(value, "parameter")
				if err := route.validate(value); err != nil {
					t.Errorf("published schema refuses a refusal without parameter: %v", err)
				}
			})
		}
	}
}

// The FileVault editor names a request field it forbids. The name is the
// client's own text, so the save route's 400 echoes it only when it is short and
// made of safe characters, and the body satisfies the published editor 400
// either way.
func TestFileVaultForbiddenFieldRefusalParameterIsBounded(t *testing.T) {
	t.Parallel()
	const path = "/api/v1/mdm/profile-editors/filevault"
	compiled := compileEditorSaveBadRequestSchema(t, path)
	hostile := hostileRefusalKeys(t)
	hostile["empty"] = ""
	for name, key := range hostile {
		t.Run(name, func(t *testing.T) {
			status, value, raw := refusalBodyFromEditorSave(t, path, &profiles.ErrFileVaultParameter{Key: key})
			if status != http.StatusBadRequest || value["error"] != "invalid-request" {
				t.Fatalf("response %d %s", status, raw)
			}
			if parameter, present := value["parameter"]; present {
				t.Fatalf("hostile field name echoed as parameter: %.80q", parameter)
			}
			if len(raw) > 2048 || strings.ContainsAny(raw, "\x00\x1b\u202e\u2066\u200b") {
				t.Fatalf("hostile field name reached the body: %.200q", raw)
			}
			if err := compiled.Validate(value); err != nil {
				t.Fatalf("refusal %s violates the published contract: %v", raw, err)
			}
		})
	}
	status, value, raw := refusalBodyFromEditorSave(t, path, &profiles.ErrFileVaultParameter{Key: "Certificate"})
	if status != http.StatusBadRequest || value["parameter"] != "Certificate" {
		t.Fatalf("safe field name not echoed: %d %s", status, raw)
	}
	if err := compiled.Validate(value); err != nil {
		t.Fatalf("refusal %s violates the published contract: %v", raw, err)
	}
}

// The whole payload is refused (no key): the payload type fills `parameter`
// through the same bound.
func TestWholePayloadRefusalParameterUsesTheSameBound(t *testing.T) {
	t.Parallel()
	status, value, raw := refusalBodyFromUpload(t, &profiles.ErrRefusedKey{Payload: "com.apple.SoftwareUpdate", Cause: profiles.KeyRefusalRemovedAtOS, Err: mdmschema.ErrRemovedAtOS})
	if status != http.StatusBadRequest || value["parameter"] != "com.apple.SoftwareUpdate" {
		t.Fatalf("%d %s", status, raw)
	}
	recorder := httptest.NewRecorder()
	(mdmProfileRoutes{}).writeFailure(recorder, &profiles.ErrSupervisedKey{Payload: "com.apple.app.lock" + strings.Repeat("x", 1000), Err: mdmschema.ErrSupervisionRequired})
	var body map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if _, present := body["parameter"]; present {
		t.Fatalf("over-long payload type echoed as parameter: %.120s", recorder.Body)
	}
}

// Every published typed refusal that carries a payload type bounds its
// `parameter` with the limits file's length and the safe character class, and
// does not require it.
func TestPublishedTypedRefusalsBoundTheParameter(t *testing.T) {
	t.Parallel()
	limit := refusalParameterLimitFromFile(t)
	service := mdmEditorRefusalService{mdmProfileServiceStub: &mdmProfileServiceStub{}}
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "test-release", Ready: endpointLogStreamOpenAPIReadiness{},
		MDMProfiles: &MDMProfileRoutesConfig{Sessions: ownerLogSessions{}, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096, FileVaultEscrowEnabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	var document map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	found := map[string]int{}
	var visit func(path string, node any)
	visit = func(path string, node any) {
		switch value := node.(type) {
		case map[string]any:
			if properties, ok := value["properties"].(map[string]any); ok {
				parameter, hasParameter := properties["parameter"].(map[string]any)
				_, hasPayloadType := properties["payloadType"]
				if _, constant := parameter["const"]; hasParameter && hasPayloadType && !constant {
					found[path]++
					if parameter["type"] != "string" || parameter["minLength"] != float64(1) || parameter["maxLength"] != float64(limit) || parameter["pattern"] != refusalParameterPattern {
						t.Errorf("%s: parameter = %v, want a string of 1..%d characters matching %s", path, parameter, limit, refusalParameterPattern)
					}
					if required, _ := value["required"].([]any); containsAny(required, "parameter") {
						t.Errorf("%s: parameter is required, but the writer omits an unsafe path", path)
					}
				}
			}
			for key, child := range value {
				visit(path+"/"+key, child)
			}
		case []any:
			for _, child := range value {
				visit(path, child)
			}
		}
	}
	visit("", document)
	for _, want := range []string{"/components/schemas/MDMProfileSupervisionRefusal", "/components/schemas/MDMProfileKeyRefusal"} {
		if found[want] == 0 {
			t.Errorf("%s publishes no bounded parameter", want)
		}
	}
	for _, path := range []string{"/api/v1/mdm/profile-editors/pppc", "/api/v1/mdm/profile-editors/sysext", "/api/v1/mdm/profile-editors/filevault"} {
		matched := 0
		for where, count := range found {
			if strings.HasPrefix(where, "/paths/"+path+"/post/responses/400") {
				matched += count
			}
		}
		if matched == 0 {
			t.Errorf("%s 400 publishes no bounded parameter", path)
		}
	}
}

func containsAny(list []any, want string) bool {
	for _, item := range list {
		if text, ok := item.(string); ok && text == want {
			return true
		}
	}
	return false
}
