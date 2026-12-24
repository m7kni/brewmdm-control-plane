package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/conformance"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/packagetaxonomy"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
)

func TestPolicyCategoryActivationRejectsEmptyExpansionHTTP(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	taxonomy := packagetaxonomy.NewService(f.h.ApplicationPool())
	if err := taxonomy.Upsert(f.ctx, packagetaxonomy.PackageMetadata{Kind: "formula", TapKey: "homebrew/core", Token: "database", Description: "database"}); err != nil {
		t.Fatal(err)
	}
	credentials := removalBrowserCredentials(f)
	router := chi.NewRouter()
	if err := MountPolicyTermRoutes(router, &PolicyTermRoutesConfig{
		Sessions: auth.NewStore(f.h.ApplicationPool()), AgentAuthority: policyTermAgentAuthorityStub{}, Evidence: policyTermEvidenceStub{}, Activation: f.policy,
		Conformance: policyTermConformanceStub{list: func(context.Context, auth.Session) (conformance.Page, error) { return conformance.Page{}, nil }}, Remediation: ownerOperationServiceStub{}, Taxonomy: taxonomy, Ceilings: versionCeilingsStub{}, CeilingAuthoring: f.policy, ExpectedOrigin: endpointTestOrigin, ResponseBytes: 1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	call := func(revision int, tag, key string) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"expectedRevision":%d,"formulae":{"admission":"allowlist","allowed":[],"required":[],"prohibited":[]},"casks":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"forbiddenLicences":[],"forbiddenPackages":[],"allowedTaps":[],"categories":{"formulae":{"allowed":[%q],"required":[],"prohibited":[]},"casks":{"allowed":[],"required":[],"prohibited":[]}}}`, revision, tag)
		request := endpointSecretOwnerRequest(http.MethodPost, "/api/v1/policy/terms/activate", body)
		request.Header.Del("Cookie")
		request.Header.Set("Idempotency-Key", key)
		addBrowserSessionCredentials(request, credentials.SessionToken, credentials.CSRFToken)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	if response := call(0, "databases", "category-positive-0001"); response.Code != http.StatusOK {
		t.Fatalf("positive activation = %d %s", response.Code, response.Body.String())
	}
	var before, after int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM policy_baselines`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	response := call(1, "missing", "category-negative-0001")
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM policy_baselines`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusBadRequest || after != before {
		t.Fatalf("empty activation = %d %s, revisions before=%d after=%d", response.Code, response.Body.String(), before, after)
	}
}

func TestBrewfileActivationCurrentHeadAndStaleHTTP(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	device := f.endpoint()
	service := brewfile.NewService(f.h.ApplicationPool(), f.policy)
	credentials := removalBrowserCredentials(f)
	router := chi.NewRouter()
	if err := MountBrewfileRoutes(router, &BrewfileRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: service, ExpectedOrigin: endpointTestOrigin}); err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body, key string) *httptest.ResponseRecorder {
		t.Helper()
		request := endpointSecretOwnerRequest(method, path, body)
		request.Header.Del("Cookie")
		if method == http.MethodGet {
			request.Header.Del("Content-Type")
			request.Header.Del("Idempotency-Key")
		} else {
			request.Header.Set("Idempotency-Key", key)
		}
		addBrowserSessionCredentials(request, credentials.SessionToken, credentials.CSRFToken)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	create := func(name string, target *string) string {
		t.Helper()
		value, err := service.Create(f.ctx, f.owner, brewfile.CreateInput{Name: name, Source: "brew \"" + name + "\"\n", TargetDeviceID: target})
		if err != nil {
			t.Fatal(err)
		}
		return value.ID
	}
	first, second, scoped := create("git", nil), create("jq", nil), create("wget", &device)
	for _, search := range []struct{ query, want string }{{"GIT", first}, {"brew", ""}} {
		response := call(http.MethodGet, "/api/v1/brewfiles/search?search="+search.query, "", "")
		var body struct {
			Items []map[string]any `json:"items"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || body.Items == nil {
			t.Fatalf("Brewfile search %s: status=%d body=%s", search.query, response.Code, response.Body)
		}
		if search.want == "" && len(body.Items) != 0 || search.want != "" &&
			(len(body.Items) != 1 || len(body.Items[0]) != 2 || body.Items[0]["id"] != search.want || body.Items[0]["name"] != "git") {
			t.Fatalf("unexpected Brewfile projection: %+v", body.Items)
		}
	}
	activate := func(id string, expected uint64, key string) *httptest.ResponseRecorder {
		return call(http.MethodPost, "/api/v1/brewfiles/"+id+"/activate", fmt.Sprintf(`{"expectedRevision":%d}`, expected), key)
	}
	requireHead := func(id string, expected float64) {
		t.Helper()
		response := call(http.MethodGet, "/api/v1/brewfiles", "", "")
		if response.Code != 200 {
			t.Fatalf("list=%d %s", response.Code, response.Body.String())
		}
		var body struct {
			Items []map[string]any `json:"items"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		for _, item := range body.Items {
			if item["id"] == id {
				if item["currentPolicyRevision"] != expected {
					t.Errorf("current head=%v want %v", item["currentPolicyRevision"], expected)
				}
				return
			}
		}
		t.Fatal("missing Brewfile")
	}
	requireHead(second, 0)
	if response := activate(first, 0, "activation-head-first"); response.Code != 200 {
		t.Fatalf("first=%d %s", response.Code, response.Body.String())
	}
	requireHead(second, 1)
	requireHead(scoped, 0) // Fleet inheritance is not the device selector's publication head.
	if response := activate(second, 1, "activation-head-second"); response.Code != 200 {
		t.Fatalf("second=%d %s", response.Code, response.Body.String())
	}
	requireHead(first, 2)
	witness := func() string {
		return f.witness("brewfile") + f.witness("policy_") + f.witness("fleet_config_") + f.witness("audit_")
	}
	requireStale := func(id string, revision uint64) {
		t.Helper()
		before := witness()
		response := activate(id, revision, "activation-head-stale-"+id)
		var body map[string]any
		_ = json.Unmarshal(response.Body.Bytes(), &body)
		if response.Code != 409 || body["error"] != "resource-conflict" || body["retryable"] != false || body["cause"] == nil || body["requestId"] == nil {
			t.Fatalf("stale=%d %s", response.Code, response.Body.String())
		}
		if after := witness(); after != before {
			t.Fatal("stale activation mutated publication or custody")
		}
	}
	requireStale(first, 1)
	if response := activate(scoped, 0, "activation-head-scoped"); response.Code != 200 {
		t.Fatalf("scoped=%d %s", response.Code, response.Body.String())
	}
	requireHead(scoped, 3)
	requireHead(second, 2)
	requireStale(scoped, 0)
	// Replays keep their original expected revision and do not republish.
	before := witness()
	if response := activate(scoped, 0, "activation-head-scoped"); response.Code != 200 {
		t.Fatalf("replay=%d %s", response.Code, response.Body.String())
	}
	if witness() != before {
		t.Fatal("replay mutated publication or custody")
	}
	groupID := f.consoleGroup("Activation selected", device)
	groupSet, err := service.Create(f.ctx, f.owner, brewfile.CreateInput{Name: "Group tools", Source: "brew \"curl\"\n", TargetGroup: &brewfile.TargetGroup{GroupID: groupID, Revision: 1, Priority: 10}})
	if err != nil {
		t.Fatal(err)
	}
	requireHead(groupSet.ID, 0)
	if response := activate(groupSet.ID, 0, "activation-head-group"); response.Code != 200 {
		t.Fatalf("group=%d %s", response.Code, response.Body.String())
	}
	requireHead(groupSet.ID, 4)
	requireHead(scoped, 3)
	requireHead(first, 2)
	requireStale(groupSet.ID, 0)
	if _, err := f.groups.Revise(f.ctx, groups.ReviseInput{UserID: f.owner.UserID, SessionID: f.owner.ID, GroupID: groupID, Name: "Activation selected", EndpointIDs: []string{device}, IdempotencyDigest: digestOf("activation-group-revise"), RequestFingerprint: digestOf("activation-group-revise-fingerprint")}); err != nil {
		t.Fatal(err)
	}
	revisedSet, err := service.Create(f.ctx, f.owner, brewfile.CreateInput{Name: "Revised group tools", Source: "brew \"wget\"\n", TargetGroup: &brewfile.TargetGroup{GroupID: groupID, Revision: 2, Priority: 10}})
	if err != nil {
		t.Fatal(err)
	}
	// A new membership snapshot replaces this group's last activation, not a
	// separate never-published selector. Revision/priority are not head keys.
	requireHead(revisedSet.ID, 4)
	// Concurrent browser requests observe the same head: only one publishes.
	raceA, raceB := create("curl", nil), create("wget", nil)
	var wg sync.WaitGroup
	responses := make(chan *httptest.ResponseRecorder, 2)
	for _, id := range []string{raceA, raceB} {
		wg.Add(1)
		go func(id string) { defer wg.Done(); responses <- activate(id, 2, "activation-head-race-"+id) }(id)
	}
	wg.Wait()
	close(responses)
	successes, conflicts := 0, 0
	for response := range responses {
		switch response.Code {
		case 200:
			successes++
		case 409:
			conflicts++
		default:
			t.Fatalf("race=%d %s", response.Code, response.Body.String())
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("race successes=%d conflicts=%d", successes, conflicts)
	}
	f.requireSignedRevisions(5, 5)
}

// Validate actual error-writer bodies against the public 409 union, including
// metadata enrichment and the ownership refusal's exact three-field contract.
func TestBrewfileActivationConflictOpenAPI(t *testing.T) {
	t.Parallel()
	document := completeOpenAPIDocumentForTest()
	operation := document["paths"].(map[string]any)["/api/v1/brewfiles/{brewfileId}/activate"].(map[string]any)["post"].(map[string]any)
	schema := operation["responses"].(map[string]any)["409"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"]
	encoded, err := json.Marshal(schema)
	if err != nil {
		t.Fatal(err)
	}
	var normalized any
	if err := json.Unmarshal(encoded, &normalized); err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource("https://activation.test/conflict", normalized); err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile("https://activation.test/conflict")
	if err != nil {
		t.Fatal(err)
	}
	for _, failure := range []error{policy.ErrActivationConflict, brewfile.ErrUnqualifiedContribution, &brewfile.SelectorConflictError{DeviceID: uuid.NewString(), FirstGroupID: uuid.NewString(), FirstGroupName: "First", SecondGroupID: uuid.NewString(), SecondGroupName: "Second"}} {
		response := httptest.NewRecorder()
		(brewfileRoutes{}).failure(response, failure)
		var body any
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if response.Code != 409 {
			t.Fatalf("conflict=%d", response.Code)
		}
		if err := compiled.Validate(body); err != nil {
			t.Fatalf("body=%s schema=%v", response.Body.String(), err)
		}
		if object := body.(map[string]any); object["error"] == "selector-conflict" {
			object["groups"].([]any)[0].(map[string]any)["unexpected"] = true
			if compiled.Validate(body) == nil {
				t.Fatal("selector group items must be closed")
			}
		}
	}
	ownership := map[string]any{"error": "code-owned", "resourceKey": "tools", "sourceRevision": strings.Repeat("a", 40)}
	if err := compiled.Validate(ownership); err != nil {
		t.Fatal(err)
	}
	ownership["cause"] = "unexpected metadata"
	if compiled.Validate(ownership) == nil {
		t.Fatal("code-owned contract widened")
	}
}
