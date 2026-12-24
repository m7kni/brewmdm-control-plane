package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

type mdmProfileEditorMountStub struct {
	*mdmProfileServiceStub
	mdmProfileEditorService
}

func TestMDMPPPCEditorOpenAPIMatchesMountedRoutes(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name    string
		service MDMProfileService
		editor  bool
	}{
		{"profiles only", &mdmProfileServiceStub{}, false},
		{"profiles and editor", &mdmProfileEditorMountStub{mdmProfileServiceStub: &mdmProfileServiceStub{}}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			router, err := NewRouter(RouterConfig{
				ReleaseVersion: "test-release", Ready: endpointLogStreamOpenAPIReadiness{},
				MDMProfiles: &MDMProfileRoutesConfig{Sessions: ownerLogSessions{}, Service: test.service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096},
			})
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
			if response.Code != http.StatusOK {
				t.Fatalf("OpenAPI status=%d", response.Code)
			}
			var document struct {
				Paths map[string]json.RawMessage `json:"paths"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
				t.Fatal(err)
			}
			mounted := map[string]bool{}
			if err := chi.Walk(router.(chi.Routes), func(_ string, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
				mounted[route] = true
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{"/api/v1/mdm/profile-editors/pppc", "/api/v1/mdm/profile-editors/pppc/schema", "/api/v1/mdm/profile-editors/pppc/{documentId}", "/api/v1/mdm/profile-editors/pppc/restore/{enrolmentId}"} {
				_, advertised := document.Paths[path]
				if advertised != test.editor || mounted[path] != test.editor {
					t.Errorf("%s advertised=%t mounted=%t want=%t", path, advertised, mounted[path], test.editor)
				}
			}
			if document.Paths["/api/v1/mdm/profiles/removals"] == nil || !mounted["/api/v1/mdm/profiles/removals"] {
				t.Fatal("profile removal route must remain mounted and documented")
			}
		})
	}
}

func TestMDMPPPCEditorBrowserRefusalsHaveZeroIntentEffects(t *testing.T) {
	t.Parallel()
	router, token, csrf, harness := productionMDMProfileRemovalRouter(t, "owner")
	const body = `{"enrolmentId":"33333333-3333-4333-8333-333333333333","displayName":"Privacy","profileIdentifier":"com.example.editor","payload":{"Services":{"AddressBook":[{"Identifier":"com.example.app","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.app","Authorization":"Allow"}]}}}`
	for _, test := range []struct {
		name   string
		status int
		mutate func(*http.Request)
	}{
		{"CSRF missing", 401, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }},
		{"cross origin", 400, func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }},
		{"same site is not same origin", 400, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") }},
		{"navigation mode", 400, func(r *http.Request) { r.Header.Set("Sec-Fetch-Mode", "navigate") }},
		{"encoded content", 400, func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }},
		{"duplicate idempotency key", 400, func(r *http.Request) { r.Header.Add("Idempotency-Key", "second-editor-http-key") }},
		{"short key", 400, func(r *http.Request) { r.Header.Set("Idempotency-Key", "short") }},
		{"overlong key", 400, func(r *http.Request) { r.Header.Set("Idempotency-Key", strings.Repeat("k", 257)) }},
		{"unknown field", 400, func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader(strings.Replace(body, `"payload":`, `"route":"declarative","payload":`, 1)))
		}},
		{"nested duplicate", 400, func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader(strings.Replace(body, `"Authorization":"Allow"`, `"Authorization":"Deny","Authorization":"Allow"`, 1)))
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/mdm/profile-editors/pppc", bytes.NewBufferString(body), token, csrf)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", ownerEnrollmentTestOrigin)
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header.Set("Sec-Fetch-Mode", "cors")
			r.Header.Set("Idempotency-Key", "editor-refusal-http-key")
			test.mutate(r)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)
			if w.Code != test.status {
				t.Fatalf("status=%d want=%d body=%s", w.Code, test.status, w.Body.String())
			}
			var count int
			if err := harness.ApplicationPool().QueryRow(context.Background(), `SELECT (SELECT count(*) FROM mdm_profiles)+(SELECT count(*) FROM mdm_profile_documents)+(SELECT count(*) FROM mdm_profile_document_revisions)+(SELECT count(*) FROM mdm_profile_assignments)+(SELECT count(*) FROM mdm_commands)+(SELECT count(*) FROM mdm_profile_intent_receipts)+(SELECT count(*) FROM mdm_profile_route_audit)`).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Fatalf("refused request committed %d intent effects", count)
			}
		})
	}
}

func TestMDMPPPCEditorRealBrowserAuthorityAndAtomicEffects(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"owner", "admin", "operator"} {
		t.Run(role, func(t *testing.T) {
			router, token, csrf, harness := productionMDMProfileRemovalRouter(t, role)
			body := `{"enrolmentId":"33333333-3333-4333-8333-333333333333","displayName":"Privacy","profileIdentifier":"com.example.editor","payload":{"Services":{"AddressBook":[{"Identifier":"com.example.app","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.app","Authorization":"Allow"}]}}}`
			request := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/mdm/profile-editors/pppc", bytes.NewBufferString(body), token, csrf)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", ownerEnrollmentTestOrigin)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")
			request.Header.Set("Idempotency-Key", "editor-http-atomic-key")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusAccepted {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			var docs, revisions, assignments, commands int
			if err := harness.ApplicationPool().QueryRow(context.Background(), `SELECT (SELECT count(*) FROM mdm_profile_documents),(SELECT count(*) FROM mdm_profile_document_revisions),(SELECT count(*) FROM mdm_profile_assignments),(SELECT count(*) FROM mdm_commands)`).Scan(&docs, &revisions, &assignments, &commands); err != nil {
				t.Fatal(err)
			}
			assertPPPCResponseSchema(t, "/api/v1/mdm/profile-editors/pppc", "post", "202", response.Body.Bytes())
			if docs != 1 || revisions != 1 || assignments != 1 || commands != 1 {
				t.Fatalf("partial or unauthorized effects=%d,%d,%d,%d", docs, revisions, assignments, commands)
			}
			var saved struct {
				Document struct {
					ID string `json:"id"`
				}
				Assignment struct {
					DocumentID string `json:"documentId"`
				}
			}
			if err := json.Unmarshal(response.Body.Bytes(), &saved); err != nil {
				t.Fatal(err)
			}
			if saved.Assignment.DocumentID != saved.Document.ID {
				t.Fatal("save response omitted its editor document linkage")
			}
			get := ownerLogRequestWithCredentials(http.MethodGet, "/api/v1/mdm/profile-editors/pppc/"+saved.Document.ID, nil, token, csrf)
			get.Header.Set("Sec-Fetch-Site", "same-origin")
			get.Header.Set("Sec-Fetch-Mode", "cors")
			read := httptest.NewRecorder()
			router.ServeHTTP(read, get)
			if read.Code != http.StatusOK || read.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("document read=%d %s", read.Code, read.Body.String())
			}
			assertPPPCResponseSchema(t, "/api/v1/mdm/profile-editors/pppc/{documentId}", "get", "200", read.Body.Bytes())
			getSchema := ownerLogRequestWithCredentials(http.MethodGet, "/api/v1/mdm/profile-editors/pppc/schema?enrolmentId=33333333-3333-4333-8333-333333333333", nil, token, csrf)
			getSchema.Header.Set("Sec-Fetch-Site", "same-origin")
			getSchema.Header.Set("Sec-Fetch-Mode", "cors")
			schemaResponse := httptest.NewRecorder()
			router.ServeHTTP(schemaResponse, getSchema)
			if schemaResponse.Code != http.StatusOK {
				t.Fatalf("schema=%d %s", schemaResponse.Code, schemaResponse.Body.String())
			}
			assertPPPCResponseSchema(t, "/api/v1/mdm/profile-editors/pppc/schema", "get", "200", schemaResponse.Body.Bytes())
		})
	}
}

func TestMDMProfileEditorSupportResponseContract(t *testing.T) {
	t.Parallel()
	for _, editor := range []string{"pppc", "sysext"} {
		t.Run(editor, func(t *testing.T) {
			router, token, csrf, _ := productionMDMProfileRemovalRouter(t, "owner")
			path := "/api/v1/mdm/profile-editors/" + editor + "/schema"
			request := ownerLogRequestWithCredentials(http.MethodGet, path+"?enrolmentId=33333333-3333-4333-8333-333333333333", nil, token, csrf)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("schema=%d %s", response.Code, response.Body.String())
			}
			assertPPPCResponseSchema(t, path, "get", "200", response.Body.Bytes())
			compiled := compilePPPCResponseSchema(t, path, "get", "200")
			validate := func(key string, value any, remove bool) error {
				t.Helper()
				var descriptor map[string]any
				if err := json.Unmarshal(response.Body.Bytes(), &descriptor); err != nil {
					t.Fatal(err)
				}
				var support map[string]any
				for _, field := range descriptor["fields"].([]any) {
					rows := field.(map[string]any)["support"].([]any)
					if len(rows) > 0 {
						support = rows[0].(map[string]any)
						break
					}
				}
				if support == nil {
					t.Fatal("real descriptor has no Support row")
				}
				if remove {
					delete(support, key)
				} else {
					support[key] = value
				}
				return compiled.Validate(descriptor)
			}
			for _, key := range []string{"Supervised", "RequiresADE", "SharedIPadDeviceChannel", "SharedIPadUserChannel"} {
				for _, value := range []any{nil, false, true} {
					if err := validate(key, value, false); err != nil {
						t.Errorf("%s rejected nullable boolean %v: %v", key, value, err)
					}
				}
				for _, value := range []any{"false", float64(0), []any{}} {
					if err := validate(key, value, false); err == nil {
						t.Errorf("%s accepted non-boolean %v", key, value)
					}
				}
			}
			for _, value := range []any{nil, []any{}, []any{"system", "user"}} {
				if err := validate("SharedIPadAllowedScopes", value, false); err != nil {
					t.Errorf("scopes rejected null or string array %v: %v", value, err)
				}
			}
			for _, value := range []any{"system", []any{false}} {
				if err := validate("SharedIPadAllowedScopes", value, false); err == nil {
					t.Errorf("scopes accepted invalid value %v", value)
				}
			}
			for _, value := range []any{"", "allowed"} {
				if err := validate("SharedIPadMode", value, false); err != nil {
					t.Errorf("mode rejected string %v: %v", value, err)
				}
			}
			for _, value := range []any{nil, false, []any{}} {
				if err := validate("SharedIPadMode", value, false); err == nil {
					t.Errorf("mode accepted non-string %v", value)
				}
			}
			for _, key := range []string{"Supervised", "RequiresADE", "SharedIPadMode", "SharedIPadDeviceChannel", "SharedIPadUserChannel", "SharedIPadAllowedScopes"} {
				if err := validate(key, nil, true); err == nil {
					t.Errorf("Support accepted missing wire field %s", key)
				}
			}
			if err := validate("UnexpectedSupportField", true, false); err == nil {
				t.Error("Support accepted unknown field")
			}
		})
	}
}

func compilePPPCResponseSchema(t *testing.T, path, method, code string) *jsonschema.Schema {
	t.Helper()
	document := map[string]any{"components": map[string]any{"schemas": map[string]any{}}, "paths": map[string]any{}}
	addMDMProfileEditorOpenAPI(document)
	response := document["paths"].(map[string]any)[path].(map[string]any)[method].(map[string]any)["responses"].(map[string]any)[code].(map[string]any)
	content, ok := response["content"].(map[string]any)
	if !ok {
		t.Fatalf("%s %s %s omits response schema", method, path, code)
	}
	root := content["application/json"].(map[string]any)["schema"]
	resource := map[string]any{"components": document["components"], "allOf": []any{root}}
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
	if err := compiler.AddResource("https://example.test/pppc-response", decoded); err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile("https://example.test/pppc-response")
	if err != nil {
		t.Fatal(err)
	}
	return compiled
}

func assertPPPCResponseSchema(t *testing.T, path, method, code string, body []byte) {
	t.Helper()
	compiled := compilePPPCResponseSchema(t, path, method, code)
	var value map[string]any
	if err := json.Unmarshal(body, &value); err != nil {
		t.Fatal(err)
	}
	if err := compiled.Validate(value); err != nil {
		t.Fatalf("%s real response violates schema: %v", path, err)
	}
	value["unexpected"] = true
	if err := compiled.Validate(value); err == nil {
		t.Fatalf("%s response schema accepted an unknown field", path)
	}
}

func TestMDMPPPCEditorNoCommandResponsesMatchPublicContract(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"semantic no-op", "blocked predecessor"} {
		t.Run(mode, func(t *testing.T) {
			router, token, csrf, harness := productionMDMProfileRemovalRouter(t, "owner")
			const body = `{"enrolmentId":"33333333-3333-4333-8333-333333333333","displayName":"Privacy","profileIdentifier":"com.example.editor","payload":{"Services":{"AddressBook":[{"Identifier":"com.example.app","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.app","Authorization":"Allow"}]}}}`
			save := func(path, method, value, key string) map[string]any {
				t.Helper()
				r := ownerLogRequestWithCredentials(method, path, bytes.NewBufferString(value), token, csrf)
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Origin", ownerEnrollmentTestOrigin)
				r.Header.Set("Sec-Fetch-Site", "same-origin")
				r.Header.Set("Sec-Fetch-Mode", "cors")
				r.Header.Set("Idempotency-Key", key)
				w := httptest.NewRecorder()
				router.ServeHTTP(w, r)
				if w.Code != http.StatusAccepted {
					t.Fatalf("save=%d %s", w.Code, w.Body.String())
				}
				contractPath := "/api/v1/mdm/profile-editors/pppc"
				assertPPPCResponseSchema(t, contractPath, strings.ToLower(method), "202", w.Body.Bytes())
				var result map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
					t.Fatal(err)
				}
				return result
			}
			first := save("/api/v1/mdm/profile-editors/pppc", http.MethodPost, body, "editor-no-command-first")
			revised := body
			if mode == "blocked predecessor" {
				queue := mdmcommand.NewPostgresQueue(harness.ApplicationPool())
				if reply, err := queue.ReportAndNext(context.Background(), uuid.MustParse("33333333-3333-4333-8333-333333333333"), mdmcommand.Result{Status: "Idle"}); err != nil || reply.Command == nil {
					t.Fatalf("predecessor poll=%#v err=%v", reply, err)
				}
				revised = strings.Replace(body, `"displayName":"Privacy"`, `"displayName":"Revised privacy"`, 1)
			}
			document := first["document"].(map[string]any)
			path := "/api/v1/mdm/profile-editors/pppc"
			revised = strings.Replace(revised, `{"enrolmentId":`, `{"documentId":"`+document["id"].(string)+`","enrolmentId":`, 1)
			result := save(path, http.MethodPost, revised, "editor-no-command-revision")
			assignment := result["assignment"].(map[string]any)
			if assignment["id"] != nil || assignment["commandUuid"] != nil {
				t.Fatalf("no command response fabricated identities: %v %v", assignment["id"], assignment["commandUuid"])
			}
			if assignment["state"] == "queued" {
				t.Fatal("no command response claims a queued delivery")
			}
			if replay := save(path, http.MethodPost, revised, "editor-no-command-revision"); !bytes.Equal(mustPPPCJSON(t, result), mustPPPCJSON(t, replay)) {
				t.Fatal("nullable response replay changed")
			}
			var commands, deliveries int
			if err := harness.ApplicationPool().QueryRow(context.Background(), `SELECT (SELECT count(*) FROM mdm_commands),(SELECT count(*) FROM mdm_profile_deliveries)`).Scan(&commands, &deliveries); err != nil {
				t.Fatal(err)
			}
			if commands != 1 || deliveries != 1 {
				t.Fatalf("no-command save created delivery effects: commands=%d deliveries=%d", commands, deliveries)
			}
		})
	}
}

func mustPPPCJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestMDMPPPCEditorOpenAPIAdvertisesBrowserAuthorityAndResponses(t *testing.T) {
	t.Parallel()
	document := map[string]any{"components": map[string]any{"schemas": map[string]any{}}, "paths": map[string]any{}}
	addMDMProfileEditorOpenAPI(document)
	paths := document["paths"].(map[string]any)
	for path, value := range paths {
		for method, raw := range value.(map[string]any) {
			operation := raw.(map[string]any)
			if operation["security"] == nil {
				t.Fatalf("%s %s omitted browser security", method, path)
			}
			responses := operation["responses"].(map[string]any)
			for _, code := range []string{"400", "401", "403"} {
				if responses[code] == nil {
					t.Fatalf("%s omitted refusal %s", path, code)
				}
			}
		}
	}
}
