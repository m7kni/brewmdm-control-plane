package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func builderReadServerHTTP(t *testing.T, pool *pgxpool.Pool) func(mountedSyncIdentity, string, func(*http.Request)) (int, string) {
	t.Helper()
	router, err := NewRouter(RouterConfig{ReleaseVersion: "builder-test", Ready: mdmDeclarationRouterReady{}, MDMBuilder: &MDMBuilderRoutesConfig{Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin}})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(router)
	t.Cleanup(server.Close)
	server.Client().Timeout = 15 * time.Second
	return func(identity mountedSyncIdentity, path string, alter func(*http.Request)) (int, string) {
		return declarationsReadHTTP(t, server, identity, func(request *http.Request) {
			request.URL.Path = path
			if alter != nil {
				alter(request)
			}
		})
	}
}

// One database, one server: the builder contract is static data, so the only
// stateful assertions are authentication, persisted fleet.read and transport.
func TestMDMBuilderReadsServeTheFrozenContract(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	auditor := seedDeclarationsReader(ctx, t, h, 0, "auditor")
	read := builderReadServerHTTP(t, h.ApplicationPool())

	status, body := read(auditor, mdmBuilderTypesPath, nil)
	var catalogue schema.BuilderCatalogue
	if status != 200 || json.Unmarshal([]byte(body), &catalogue) != nil {
		t.Fatalf("catalogue status=%d body=%.200s", status, body)
	}
	want, err := schema.LoadBuilderCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(catalogue, want) {
		t.Fatal("catalogue route does not serve the generated catalogue")
	}
	assertClosedMembers(t, "catalogue", body, []string{"appleRevision", "format", "types"})
	// The picker groups its rows by the generated group (BMC-0401).
	groups := map[string]int{}
	for _, entry := range catalogue.Types {
		if strings.TrimSpace(entry.Group) == "" {
			t.Errorf("%s/%s is served without a picker group", entry.Family, entry.Schema)
		}
		groups[entry.Group]++
	}
	if groups["Payloads by domain"] == 0 || groups["Network"] == 0 || groups["Assets"] == 0 || groups["Activations"] != 1 {
		t.Fatalf("picker groups = %v", groups)
	}

	// Shared payload types resolve by schema file; parentheses travel unescaped.
	status, body = read(auditor, "/api/v1/mdm/builder/types/profile/com.apple.MCX(EnergySaver)", nil)
	var descriptor schema.BuilderDescriptor
	if status != 200 || json.Unmarshal([]byte(body), &descriptor) != nil || descriptor.Type.Schema != "com.apple.MCX(EnergySaver)" || descriptor.Type.PayloadType != "com.apple.MCX" || descriptor.Type.Group != "Payloads by domain" || len(descriptor.Type.Fields) == 0 {
		t.Fatalf("descriptor status=%d body=%.200s", status, body)
	}
	assertClosedMembers(t, "descriptor", body, []string{"appleRevision", "format", "type"})
	status, body = read(auditor, "/api/v1/mdm/builder/types/declaration/intelligence.settings", nil)
	if status != 200 || !strings.Contains(body, `"payloadType":"com.apple.configuration.intelligence.settings"`) || !strings.Contains(body, `"group":"Settings"`) {
		t.Fatalf("declaration descriptor status=%d body=%.200s", status, body)
	}

	for path, wantStatus := range map[string]int{
		"/api/v1/mdm/builder/types/profile/com.apple.absent":                404,
		"/api/v1/mdm/builder/types/declaration/com.apple.applicationaccess": 404,
		"/api/v1/mdm/builder/types/command/DeviceLock":                      400,
		"/api/v1/mdm/builder/types/profile/..":                              400,
		"/api/v1/mdm/builder/types/profile/com.apple.MCX%28EnergySaver%29":  400,
	} {
		if status, body := read(auditor, path, nil); status != wantStatus || strings.Contains(body, `"fields"`) {
			t.Errorf("%s status=%d want %d body=%.200s", path, status, wantStatus, body)
		}
	}
	for name, alter := range map[string]func(*http.Request){
		"missing csrf":    func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"foreign origin":  func(r *http.Request) { r.Header.Set("Origin", "https://foreign.example.test") },
		"cross-site":      func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"content type":    func(r *http.Request) { r.Header.Set("Content-Type", "application/json") },
		"idempotency key": func(r *http.Request) { r.Header.Set("Idempotency-Key", "not-a-read-header-at-all") },
		"query":           func(r *http.Request) { r.URL.RawQuery = "family=profile" },
	} {
		if status, body := read(auditor, mdmBuilderTypesPath, alter); (status != 400 && status != 401) || strings.Contains(body, `"types"`) {
			t.Errorf("%s status=%d body=%.200s", name, status, body)
		}
	}
	if status, body := read(mountedSyncIdentity{}, mdmBuilderTypesPath, nil); status != 401 || strings.Contains(body, `"types"`) {
		t.Fatalf("unauthenticated status=%d body=%.200s", status, body)
	}
	// Authority is re-resolved from the database, not the cached session role.
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE users SET state='disabled' WHERE id=$1`, auditor.session.UserID); err != nil {
		t.Fatal(err)
	}
	if status, body := read(auditor, mdmBuilderTypesPath, nil); (status != 401 && status != 403) || strings.Contains(body, `"types"`) {
		t.Fatalf("disabled user status=%d body=%.200s", status, body)
	}
	if err := MountMDMBuilderRoutes(chi.NewRouter(), MDMBuilderRoutesConfig{Pool: h.ApplicationPool(), ExpectedOrigin: "http://insecure.example.test"}); err == nil {
		t.Fatal("non-HTTPS origin accepted")
	}
}

func assertClosedMembers(t *testing.T, name, body string, want []string) {
	t.Helper()
	var members map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &members); err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(members))
	for key := range members {
		got = append(got, key)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s members = %v, want %v", name, got, want)
	}
}

// The builder contract freezes the two catalogue reads, four library reads,
// the profile draft and recorded history reads, and the Owner-only diff with values.
func TestMDMBuilderRouteShapeIsFrozen(t *testing.T) {
	t.Parallel()
	const profileHistoryPath = "/api/v1/mdm/builder/profiles/{profileId}/revisions"
	document := newOpenAPITestDocument()
	addMDMBuilderOpenAPI(document)
	paths := document["paths"].(map[string]any)
	// The palette search is the one POST: its term travels in the body, never in a URL.
	searchMethods, ok := paths["/api/v1/mdm/builder/library/search"].(map[string]any)
	if !ok || len(searchMethods) != 1 || searchMethods["post"] == nil {
		t.Fatalf("builder library search must advertise exactly one POST operation, got %v", searchMethods)
	}
	delete(paths, "/api/v1/mdm/builder/library/search")
	collectionStatuses := []string{"200", "400", "401", "403", "503"}
	resourceStatuses := []string{"200", "400", "401", "403", "404", "503"}
	wantPaths := map[string][]string{
		"/api/v1/mdm/builder/types":                                                                              collectionStatuses,
		"/api/v1/mdm/builder/types/{family}/{schema}":                                                            resourceStatuses,
		"/api/v1/mdm/builder/library":                                                                            collectionStatuses,
		"/api/v1/mdm/builder/profile-drafts/{profileId}":                                                         resourceStatuses,
		"/api/v1/mdm/builder/declarations/{declarationId}/revisions":                                             resourceStatuses,
		"/api/v1/mdm/builder/declarations/{declarationId}/revisions/{fromRevisionId}/diff/{toRevisionId}":        resourceStatuses,
		"/api/v1/mdm/builder/declarations/{declarationId}/dependencies":                                          resourceStatuses,
		"/api/v1/mdm/builder/declarations/{declarationId}/revisions/{fromRevisionId}/diff/{toRevisionId}/values": resourceStatuses,
		profileHistoryPath: resourceStatuses,
		profileHistoryPath + "/{fromRevisionId}/diff/{toRevisionId}":        resourceStatuses,
		profileHistoryPath + "/{fromRevisionId}/diff/{toRevisionId}/values": resourceStatuses,
	}
	if len(paths) != len(wantPaths) {
		t.Errorf("advertised %d builder paths, want %d", len(paths), len(wantPaths))
	}
	for path, want := range wantPaths {
		methods, ok := paths[path].(map[string]any)
		if !ok {
			t.Fatalf("missing advertised builder path %s", path)
		}
		get, ok := methods["get"].(map[string]any)
		if !ok || len(methods) != 1 {
			t.Fatalf("advertised builder path %s must have exactly one GET operation", path)
		}
		responses := get["responses"].(map[string]any)
		got := make([]string, 0, len(responses))
		for status := range responses {
			got = append(got, status)
		}
		sort.Strings(got)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("GET %s statuses = %v, want %v", path, got, want)
		}
	}
	// Every documented member exists on the Go contract, and the reverse.
	documented := func(schemaValue map[string]any) []string {
		names := []string{}
		for name := range schemaValue["properties"].(map[string]any) {
			names = append(names, name)
		}
		sort.Strings(names)
		return names
	}
	assertClosedSchema := func(name string, value map[string]any, want []string) {
		t.Helper()
		if value["additionalProperties"] != false {
			t.Errorf("%s must forbid additional properties", name)
		}
		if got := documented(value); !reflect.DeepEqual(got, want) {
			t.Errorf("%s fields = %v, want %v", name, got, want)
		}
		required, ok := value["required"].([]string)
		if !ok {
			t.Errorf("%s must declare required fields", name)
			return
		}
		got := append([]string(nil), required...)
		sort.Strings(got)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s required fields = %v, want %v", name, got, want)
		}
	}
	historySchema := paths[profileHistoryPath].(map[string]any)["get"].(map[string]any)["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	assertClosedSchema("profile history", historySchema, []string{"identifier", "profile", "revisions", "status"})
	historyProperties := historySchema["properties"].(map[string]any)
	assertClosedSchema("exact profile record", historyProperties["profile"].(map[string]any), []string{"author", "createdAt", "id", "reinstall"})
	assertClosedSchema("recorded file", historyProperties["revisions"].(map[string]any)["items"].(map[string]any), []string{"author", "createdAt", "id", "reinstall"})

	jsonNames := func(value any) []string {
		names := []string{}
		kind := reflect.TypeOf(value)
		for index := 0; index < kind.NumField(); index++ {
			name, _, _ := strings.Cut(kind.Field(index).Tag.Get("json"), ",")
			names = append(names, name)
		}
		sort.Strings(names)
		return names
	}
	descriptorSchema := paths[mdmBuilderDescriptorPath].(map[string]any)["get"].(map[string]any)["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	typeSchema := descriptorSchema["properties"].(map[string]any)["type"].(map[string]any)
	fieldSchema := typeSchema["properties"].(map[string]any)["fields"].(map[string]any)["items"].(map[string]any)
	supportSchema := fieldSchema["properties"].(map[string]any)["support"].(map[string]any)["items"].(map[string]any)
	catalogueSchema := paths[mdmBuilderTypesPath].(map[string]any)["get"].(map[string]any)["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	summarySchema := catalogueSchema["properties"].(map[string]any)["types"].(map[string]any)["items"].(map[string]any)
	for name, pair := range map[string][2][]string{
		"descriptor": {documented(descriptorSchema), jsonNames(schema.BuilderDescriptor{})},
		"type":       {documented(typeSchema), jsonNames(schema.BuilderType{})},
		"field":      {documented(fieldSchema), jsonNames(schema.BuilderField{})},
		"support":    {documented(supportSchema), jsonNames(schema.BuilderSupport{})},
		"catalogue":  {documented(catalogueSchema), jsonNames(schema.BuilderCatalogue{})},
		"summary":    {documented(summarySchema), jsonNames(schema.BuilderTypeSummary{})},
	} {
		if !reflect.DeepEqual(pair[0], pair[1]) {
			t.Errorf("%s OpenAPI members %v differ from Go contract %v", name, pair[0], pair[1])
		}
	}
}
