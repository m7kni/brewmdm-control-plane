package httpapi

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

var updateAPIReference = flag.Bool("update-api-reference", false, "rewrite docs/api/reference")

const apiReferenceSmallArea = 6

// TestAPIReferenceMatchesServedDocument keeps the published API reference equal
// to the OpenAPI document the serving composition returns. Regenerate it with
// `just gen-api-reference`.
func TestAPIReferenceMatchesServedDocument(t *testing.T) {
	t.Parallel()
	files := renderAPIReference(servedAPIReferenceDocument(t))

	root := filepath.Join("..", "..", "docs", "api")
	committed, err := filepath.Glob(filepath.Join(root, "reference", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	if *updateAPIReference {
		if err := os.MkdirAll(filepath.Join(root, "reference"), 0o750); err != nil {
			t.Fatal(err)
		}
		for _, path := range committed {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(root, name), content, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return
	}
	for _, path := range committed {
		if _, ok := files["reference/"+filepath.Base(path)]; !ok {
			t.Errorf("%s no longer has routes; run just gen-api-reference", path)
		}
	}
	for name, content := range files {
		got, err := os.ReadFile(filepath.Join(root, name)) // #nosec G304 -- names come from the renderer, under docs/api.
		if err != nil || string(got) != string(content) {
			t.Errorf("docs/api/%s does not match the served document; run just gen-api-reference", name)
		}
	}
}

func TestAPIReferenceDefinitionReader(t *testing.T) {
	t.Parallel()
	page := string(renderAPIReference(servedAPIReferenceDocument(t))["reference/agent.md"])
	for _, endpoint := range []struct {
		name, operation string
	}{
		{"scope", "GET /agent/v1/app-reporting/definition-files/scope"},
		{"receipt", "POST /agent/v1/app-reporting/definition-files"},
	} {
		t.Run(endpoint.name, func(t *testing.T) {
			_, rest, ok := strings.Cut(page, "## `"+endpoint.operation+"`\n")
			if !ok {
				t.Fatalf("agent reference is missing %s", endpoint.operation)
			}
			section, _, _ := strings.Cut(rest, "\n## ")
			_, rest, ok = strings.Cut(section, "`BrewMDM-Definition-Reader`")
			if !ok {
				t.Fatal("definition reader parameter is missing")
			}
			header, _, _ := strings.Cut(rest, "\n")
			for _, want := range []string{
				"(header)", // Required only for capable agents, not for legacy readers.
				"`shared-labels-v1`",
				"Send once on each page and receipt if this agent can read the shared App Auto-Patch definitions",
				"withdraws previous support",
				"Only the original Audacity locations are available without it",
			} {
				if !strings.Contains(header, want) {
					t.Errorf("definition reader parameter is missing %q", want)
				}
			}
			if endpoint.name == "scope" && !strings.Contains(section, "`after` (query)") {
				t.Error("definition scope is missing the optional after query parameter")
			}
		})
	}
}

func servedAPIReferenceDocument(t *testing.T) map[string]any {
	t.Helper()
	response := httptest.NewRecorder()
	composeFullManifestRouter(t, oidcOnlyManifestConfig(t)).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("OpenAPI document: HTTP %d", response.Code)
	}
	var document map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	return document
}

func TestAPIReferenceAgentCredentialPresets(t *testing.T) {
	t.Parallel()
	const revoke = "/api/v1/devices/{deviceId}/revoke"
	paths := map[string]any{revoke: map[string]any{"post": map[string]any{}}}
	document := map[string]any{"paths": paths}
	addDeviceErasureOpenAPI(document)
	agent := map[string]any{"POST " + deviceErasurePath: "", "POST " + revoke: ""}
	for path, want := range map[string]string{deviceErasurePath: "Owner or Admin", revoke: "Owner or Admin"} {
		var page strings.Builder
		body := apiReferenceMap(apiReferenceMap(paths[path])["post"])
		renderAPIReferenceOperation(&page, document, agent, apiReferenceOperation{"POST", path, body})
		if !strings.Contains(page.String(), "Agent credential: any "+want+" credential.") {
			t.Errorf("POST %s: want %s credential, got %s", path, want, page.String())
		}
		_, after, _ := strings.Cut(page.String(), "Bearer requests")
		bearer, _, _ := strings.Cut(after, ".")
		if path == deviceErasurePath && !strings.Contains(bearer, "Owner or Admin") {
			t.Error("device erasure must describe the issuer's current Owner or Admin authority")
		}
	}
}

type apiReferenceOperation struct {
	method, path string
	body         map[string]any
}

func renderAPIReference(document map[string]any) map[string][]byte {
	files := map[string][]byte{}

	areas := map[string][]apiReferenceOperation{}
	for path, item := range apiReferenceMap(document["paths"]) {
		for method, operation := range apiReferenceMap(item) {
			switch method {
			case "get", "post", "put", "patch", "delete":
				area := apiReferenceArea(path)
				areas[area] = append(areas[area], apiReferenceOperation{strings.ToUpper(method), path, apiReferenceMap(operation)})
			}
		}
	}
	for area, operations := range areas {
		if len(operations) >= apiReferenceSmallArea || area == "other" || area == "mdm" {
			continue
		}
		into := "other"
		if strings.HasPrefix(area, "mdm-") {
			into = "mdm"
		}
		areas[into] = append(areas[into], operations...)
		delete(areas, area)
	}
	names := make([]string, 0, len(areas))
	for name := range areas {
		names = append(names, name)
	}
	slices.Sort(names)

	agent := apiReferenceMap(document["x-agent-credential-operations"])
	var index strings.Builder
	index.WriteString(apiReferenceIntroduction)
	for _, name := range names {
		operations := areas[name]
		slices.SortFunc(operations, func(a, b apiReferenceOperation) int {
			return strings.Compare(a.path+" "+a.method, b.path+" "+b.method)
		})
		fmt.Fprintf(&index, "| [%s](%s.md) | %d |\n", name, name, len(operations))

		var page strings.Builder
		fmt.Fprintf(&page, "---\nkind: reference\nreader: integrator\n---\n\n# API: %s\n\nGenerated from the served OpenAPI document. See the [API reference](index.md) for authentication.\n", name)
		for _, operation := range operations {
			renderAPIReferenceOperation(&page, document, agent, operation)
		}
		files["reference/"+name+".md"] = []byte(page.String())
	}
	files["reference/index.md"] = []byte(index.String())
	return files
}

const apiReferenceIntroduction = `# API reference

This reference is generated from the OpenAPI document the server publishes at
` + "`/api/v1/openapi.json`" + `, with every optional feature mounted. Your server
mounts only what it is configured for, so its own document is the authority.
Schemas and numeric limits are in that document, not here.

People call these routes through the console with a browser session. Scripts use
an [agent credential](../../agent-credentials.md#agent-credentials) as
` + "`Authorization: Bearer`" + `, with no cookie, ` + "`Origin`" + `, CSRF or Fetch Metadata
headers. Each route that admits one names the capability it needs. The BrewMDM
agent and Apple devices authenticate with their own device identity, not with
these credentials.

| Area | Operations |
| --- | --- |
`

func renderAPIReferenceOperation(page *strings.Builder, document, agent map[string]any, operation apiReferenceOperation) {
	fmt.Fprintf(page, "\n## `%s %s`\n", operation.method, operation.path)
	for _, key := range []string{"summary", "description"} {
		if text, ok := operation.body[key].(string); ok && text != "" {
			fmt.Fprintf(page, "\n%s\n", apiReferenceText(text))
		}
	}
	var facts []string
	key := operation.method + " " + operation.path
	if capability, ok := agent[key].(string); ok {
		if capability == "" {
			// The empty capability does not distinguish structural presets.
			presets := "Owner"
			for _, clause := range buildRouteOperation(key, routeAuthorityManifest[key]).AnyOf {
				if !clause.PersonOnly && slices.Contains(clause.Presets, authz.Admin) {
					presets = "Owner or Admin"
					break
				}
			}
			facts = append(facts, "Agent credential: any "+presets+" credential.")
		} else {
			facts = append(facts, "Agent credential: `"+capability+"`.")
		}
	}
	parameters, _ := operation.body["parameters"].([]any)
	var described []string
	var parameterDetails bool
	for _, raw := range parameters {
		parameter := apiReferenceResolve(document, apiReferenceMap(raw))
		name, _ := parameter["name"].(string)
		in, _ := parameter["in"].(string)
		if name == "" {
			continue
		}
		label := apiReferenceCode(name) + " (" + in
		if required, _ := parameter["required"].(bool); required {
			label += ", required"
		}
		label += ")"
		schema := apiReferenceResolve(document, apiReferenceMap(parameter["schema"]))
		if fixed := apiReferenceFixedValue(schema); fixed != "" {
			label += ". Fixed value: " + fixed
			parameterDetails = true
		}
		text, _ := parameter["description"].(string)
		if strings.TrimSpace(text) == "" {
			text, _ = schema["description"].(string)
		}
		if text = apiReferenceParameterText(text); text != "" {
			label += ". " + text
			parameterDetails = true
		}
		described = append(described, label)
	}
	if len(described) > 0 {
		slices.Sort(described)
		if parameterDetails {
			facts = append(facts, "Parameters:\n    - "+strings.Join(described, "\n    - "))
		} else {
			facts = append(facts, "Parameters: "+strings.Join(described, ", ")+".")
		}
	}
	request := apiReferenceMap(operation.body["requestBody"])
	content := apiReferenceMap(request["content"])
	mediaTypes := make([]string, 0, len(content))
	for mediaType := range content {
		mediaTypes = append(mediaTypes, mediaType)
	}
	slices.Sort(mediaTypes)
	for _, mediaType := range mediaTypes {
		schema := apiReferenceResolve(document, apiReferenceMap(apiReferenceMap(content[mediaType])["schema"]))
		facts = append(facts, "Request body: `"+mediaType+"`"+apiReferenceFields(schema)+".")
	}
	responses := apiReferenceMap(operation.body["responses"])
	statuses := make([]string, 0, len(responses))
	for status := range responses {
		statuses = append(statuses, status)
	}
	slices.Sort(statuses)
	described = described[:0]
	for _, status := range statuses {
		text, _ := apiReferenceMap(responses[status])["description"].(string)
		described = append(described, strings.TrimSpace(status+" "+apiReferenceText(strings.TrimSuffix(text, "."))))
	}
	if len(described) > 0 {
		facts = append(facts, "Responses: "+strings.Join(described, "; ")+".")
	}
	if len(facts) > 0 {
		page.WriteString("\n")
	}
	for _, fact := range facts {
		page.WriteString("- " + fact + "\n")
	}
}

func apiReferenceFixedValue(schema map[string]any) string {
	value, ok := schema["const"]
	if !ok {
		return ""
	}
	if text, ok := value.(string); ok {
		if text == "" {
			return "the empty string"
		}
		return apiReferenceCode(text)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return apiReferenceCode(string(encoded))
}

func apiReferenceCode(value string) string {
	if strings.ContainsAny(value, "\r\n\t") {
		value = strconv.Quote(value)
	}
	fence := "`"
	for strings.Contains(value, fence) {
		fence += "`"
	}
	if strings.HasPrefix(value, "`") || strings.HasSuffix(value, "`") ||
		(strings.HasPrefix(value, " ") && strings.HasSuffix(value, " ") && strings.TrimSpace(value) != "") {
		value = " " + value + " "
	}
	return fence + value + fence
}

func apiReferenceParameterText(value string) string {
	// Keep parameter prose literal within the generated list item.
	value = strings.NewReplacer("&", "&amp;", "\\", `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "\r", " ").Replace(value)
	return apiReferenceText(value)
}

// apiReferenceFields lists the top-level fields of an object schema, required
// ones first.
func apiReferenceFields(schema map[string]any) string {
	required := map[string]bool{}
	names, _ := schema["required"].([]any)
	for _, name := range names {
		if text, ok := name.(string); ok {
			required[text] = true
		}
	}
	var first, rest []string
	for name := range apiReferenceMap(schema["properties"]) {
		if required[name] {
			first = append(first, "`"+name+"` (required)")
		} else {
			rest = append(rest, "`"+name+"`")
		}
	}
	slices.Sort(first)
	slices.Sort(rest)
	fields := append(first, rest...)
	if len(fields) == 0 {
		return ""
	}
	return " with " + strings.Join(fields, ", ")
}

func apiReferenceResolve(document, value map[string]any) map[string]any {
	reference, ok := value["$ref"].(string)
	if !ok {
		return value
	}
	node := document
	for _, part := range strings.Split(strings.TrimPrefix(reference, "#/"), "/") {
		node = apiReferenceMap(node[part])
	}
	return node
}

func apiReferenceMap(value any) map[string]any {
	node, _ := value.(map[string]any)
	return node
}

func apiReferenceArea(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case len(parts) >= 4 && parts[2] == "mdm" && !strings.HasPrefix(parts[3], "{"):
		return "mdm-" + parts[3]
	case len(parts) >= 3 && parts[0] == "api" && parts[1] == "v1":
		return strings.TrimSuffix(parts[2], ".json")
	case parts[0] == "agent" || parts[0] == "scim":
		return parts[0]
	default:
		return "other"
	}
}

func apiReferenceText(value string) string {
	return strings.NewReplacer("<", "&lt;", ">", "&gt;", "|", "\\|", "\n", " ", "{", "&#123;", "}", "&#125;").Replace(strings.TrimSpace(value))
}
