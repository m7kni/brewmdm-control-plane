package fleetbrewfilesuite

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// Compile fragments of the actual served document, preserving local component
// references. A disconnected copy of the response schema would miss drift.
func servedBrewfileSchema(t *testing.T, document any, fragment string) *jsonschema.Schema {
	t.Helper()
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource("https://contract.test/openapi", document); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile("https://contract.test/openapi#" + fragment)
	if err != nil {
		t.Fatalf("served contract fragment %s: %v", fragment, err)
	}
	return schema
}

func TestSavedBrewfileSourceHTTPServedOpenAPIConformance(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	credentials := removalBrowserCredentials(f)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "source-contract-test", Ready: fleetHTTPReady{}, Brewfiles: &httpapi.BrewfileRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: brewfile.NewService(f.h.ApplicationPool(), f.policy, audit.NewPostgresAppender()), ExpectedOrigin: endpointTestOrigin}})
	if err != nil {
		t.Fatal(err)
	}
	docResponse := httptest.NewRecorder()
	router.ServeHTTP(docResponse, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	if docResponse.Code != 200 {
		t.Fatalf("served schema=%d", docResponse.Code)
	}
	var document any
	if err := json.Unmarshal(docResponse.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string, configure ...func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		req := endpointSecretOwnerRequest(method, path, body)
		req.Header.Del("Cookie")
		req.Header.Del("Idempotency-Key")
		if method == http.MethodGet {
			req.Header.Del("Content-Type")
		}
		addBrowserSessionCredentials(req, credentials.SessionToken, credentials.CSRFToken)
		for _, configure := range configure {
			configure(req)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	decode := func(response *httptest.ResponseRecorder, status int) any {
		t.Helper()
		if response.Code != status {
			t.Fatalf("HTTP%d, want%d: %s", response.Code, status, response.Body.String())
		}
		var value any
		if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	body := `{"name":"Served contract","source":"brew \"git\"\n","authoritative":false}`
	created := decode(request(http.MethodPost, "/api/v1/brewfiles", body), 201).(map[string]any)
	id := created["id"].(string)
	listed := decode(request(http.MethodGet, "/api/v1/brewfiles", ""), 200)
	editBody := `{"name":"Served contract","source":"brew \"jq\"\n","authoritative":false,"expectedConfigurationRevision":1}`
	withBearer := func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer fixture-not-browser-authority")
	}
	// A bearer header cannot replace the browser session and CSRF credentials:
	// on its own, an unusable bearer credential is refused as unauthenticated.
	decode(request(http.MethodPut, "/api/v1/brewfiles/"+id, editBody, func(req *http.Request) {
		withBearer(req)
		for _, name := range []string{"Cookie", "X-CSRF-Token", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode"} {
			req.Header.Del(name)
		}
	}), 401)
	// Beside any browser credential or fetch metadata it is refused as an
	// invalid request before either authority is read, with or without a
	// valid browser session.
	decode(request(http.MethodPut, "/api/v1/brewfiles/"+id, editBody, func(req *http.Request) {
		withBearer(req)
		req.Header.Del("Cookie")
		req.Header.Del("X-CSRF-Token")
	}), 400)
	decode(request(http.MethodPut, "/api/v1/brewfiles/"+id, editBody, withBearer), 400)
	// Browser authority alone edits. The edit names revision 1, so it also
	// shows that none of the refused requests changed the Brewfile.
	edited := decode(request(http.MethodPut, "/api/v1/brewfiles/"+id, editBody), 200)
	for _, item := range []struct {
		name, fragment string
		value          any
	}{
		{"POST", "/paths/~1api~1v1~1brewfiles/post/responses/201/content/application~1json/schema", created},
		{"GET", "/paths/~1api~1v1~1brewfiles/get/responses/200/content/application~1json/schema", listed},
		{"PUT", "/paths/~1api~1v1~1brewfiles~1{brewfileId}/put/responses/200/content/application~1json/schema", edited},
	} {
		t.Run(item.name, func(t *testing.T) {
			if err := servedBrewfileSchema(t, document, item.fragment).Validate(item.value); err != nil {
				t.Fatalf("actual %s response violates served closed schema: %v", item.name, err)
			}
		})
	}
	t.Run("bounded response revision", func(t *testing.T) {
		schema := servedBrewfileSchema(t, document, "/components/schemas/BrewfileSetV1")
		for _, value := range []any{nil, float64(0), 1.5, float64(9007199254740992)} {
			responseCopy := map[string]any{}
			for k, v := range created {
				responseCopy[k] = v
			}
			if value == nil {
				delete(responseCopy, "configurationRevision")
			} else {
				responseCopy["configurationRevision"] = value
			}
			if schema.Validate(responseCopy) == nil {
				t.Errorf("response accepted missing/invalid configurationRevision=%v", value)
			}
		}
		responseCopy := map[string]any{}
		for k, v := range created {
			responseCopy[k] = v
		}
		responseCopy["configurationRevision"] = float64(9007199254740991)
		if err := schema.Validate(responseCopy); err != nil {
			t.Fatalf("safe response upper bound: %v", err)
		}
		responseCopy["unexpected"] = true
		if schema.Validate(responseCopy) == nil {
			t.Fatal("response object is no longer closed")
		}
	})
	t.Run("bounded required expected revision", func(t *testing.T) {
		schema := servedBrewfileSchema(t, document, "/paths/~1api~1v1~1brewfiles~1{brewfileId}/put/requestBody/content/application~1json/schema")
		var valid map[string]any
		if err := json.Unmarshal([]byte(editBody), &valid); err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(valid); err != nil {
			t.Fatal(err)
		}
		for _, value := range []any{nil, float64(0), 1.5, float64(9007199254740991), float64(9007199254740992)} {
			requestCopy := map[string]any{}
			for k, v := range valid {
				requestCopy[k] = v
			}
			if value == nil {
				delete(requestCopy, "expectedConfigurationRevision")
			} else {
				requestCopy["expectedConfigurationRevision"] = value
			}
			if schema.Validate(requestCopy) == nil {
				t.Errorf("request accepted missing/invalid expectedConfigurationRevision=%v", value)
			}
		}
		valid["expectedConfigurationRevision"] = float64(9007199254740990)
		if err := schema.Validate(valid); err != nil {
			t.Fatalf("safe request upper bound: %v", err)
		}
		valid["unexpected"] = true
		if schema.Validate(valid) == nil {
			t.Fatal("request object is no longer closed")
		}
	})
	stale := decode(request(http.MethodPut, "/api/v1/brewfiles/"+id, editBody), 409)
	bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"Brewfile", "contract-owned", removalSpec("Contract owned", "git")})
	applied := f.post("apply", f.apply.Secret, "source-contract-owned-key", applyBody(bundle, f.planOf(bundle)), nil)
	if applied.Code != 200 {
		t.Fatalf("managed setup=%d %s", applied.Code, applied.Body.String())
	}
	var managedID string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT resource_id::text FROM fleet_config_resource_keys WHERE resource_key='contract-owned'`).Scan(&managedID); err != nil {
		t.Fatal(err)
	}
	owned := decode(request(http.MethodPut, "/api/v1/brewfiles/"+managedID, editBody), 409)
	t.Run("actual conflict and ownership refusals", func(t *testing.T) {
		schema := servedBrewfileSchema(t, document, "/paths/~1api~1v1~1brewfiles~1{brewfileId}/put/responses/409/content/application~1json/schema")
		for _, value := range []any{stale, owned} {
			if err := schema.Validate(value); err != nil {
				t.Fatalf("actual refusal=%v schema=%v", value, err)
			}
			object := value.(map[string]any)
			object["unexpected"] = true
			if schema.Validate(object) == nil {
				t.Fatalf("refusal widened: %s", fmt.Sprint(value))
			}
		}
	})
}
