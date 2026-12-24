package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func builderFixtureItems() []item {
	profile, declaration := families[2], families[3]
	macOS := []support{{os: "macOS", introduced: "14.0"}}
	iOS := []support{{os: "iOS", introduced: "15.0", deprecated: "26.4", supervised: ptrBool(true)}}
	return []item{
		// Two schema files share one payload type, as com.apple.MCX does.
		{family: profile, name: "com.apple.MCX", source: "com.apple.MCX(EnergySaver)", class: "profile", title: "Energy Saver", content: "Energy.", support: macOS},
		{family: profile, name: "com.apple.MCX", source: "com.apple.MCX(EnergySaver)", path: "Sleep", wireName: "Sleep", valueType: "<integer>", support: macOS},
		{family: profile, name: "com.apple.MCX", source: "com.apple.MCX(TimeServer)", class: "profile", title: "Time Server", support: macOS},
		{family: profile, name: "com.apple.MCX", source: "com.apple.MCX(TimeServer)", path: "timeServer", wireName: "timeServer", valueType: "<string>", presence: "required", support: macOS},
		{family: profile, name: "com.apple.applicationaccess", source: "com.apple.applicationaccess", class: "profile", title: "Restrictions", support: iOS},
		{family: profile, name: "com.apple.applicationaccess", source: "com.apple.applicationaccess", path: "allowAssistant", wireName: "allowAssistant", valueType: "<boolean>", content: "Allow Siri.\n\nDeprecated: use the declarative management\n  `com.apple.configuration.siri.settings` configuration.", support: iOS},
		{family: profile, name: "com.apple.applicationaccess", source: "com.apple.applicationaccess", path: "allowListedAppBundleIDs", wireName: "allowListedAppBundleIDs", valueType: "<array>", support: iOS},
		{family: profile, name: "com.apple.applicationaccess", source: "com.apple.applicationaccess", path: "allowListedAppBundleIDs.appAllowlistedBundleID", wireName: "appAllowlistedBundleID", valueType: "<string>", support: iOS},
		{family: profile, name: "com.apple.applicationaccess", source: "com.apple.applicationaccess", path: "forceAirPrintTrustedTLSRequirement", wireName: "forceAirPrintTrustedTLSRequirement", title: "AirPrint TLS", valueType: "<boolean>", content: "Deprecated. Use `Something` instead.", support: iOS},
		{family: profile, name: "com.apple.applicationaccess", source: "com.apple.applicationaccess", path: "allowCamera", wireName: "allowCamera", valueType: "<boolean>", content: "Deprecated: use the `Privacy` key in the declarative management `com.apple.configuration.siri.settings` configuration.", support: iOS},
		// The declaration base is the shared envelope, not an authorable type.
		{family: declaration, name: "any", source: "declarationbase", support: macOS},
		{family: declaration, name: "any", source: "declarationbase", path: "Type", wireName: "Type", valueType: "<string>", support: macOS},
		{family: declaration, name: "com.apple.configuration.siri.settings", source: "siri.settings", class: "configuration", title: "Siri", support: iOS},
		{family: declaration, name: "com.apple.configuration.siri.settings", source: "siri.settings", path: "Privacy", wireName: "Privacy", valueType: "<dictionary>", support: iOS},
		// Commands are never builder types.
		{family: families[0], name: "DeviceLock", source: "DeviceLock", support: macOS},
	}
}

func ptrBool(value bool) *bool { return &value }

// Apple reuses one subkeys node for a value that contains itself. The catalogue
// stops there and names the ancestor, for a dictionary element and for an array.
func TestBuilderCatalogueMarksRecursiveKeys(t *testing.T) {
	const source = `payloadkeys:
  - key: Entries
    type: <array>
    subkeys:
      - key: Entry
        type: <dictionary>
        subkeys: &entry
          - key: Name
            type: <string>
          - key: Folder
            type: <array>
            subkeys:
              - key: FolderEntry
                type: <dictionary>
                subkeys: *entry
  - key: Pages
    type: <array>
    subkeys: &pages
      - key: Page
        type: <dictionary>
        subkeys:
          - key: Pages
            type: <array>
            subkeys: *pages
`
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(source), &document); err != nil {
		t.Fatal(err)
	}
	declaration := families[3]
	items := []item{{family: declaration, name: "com.apple.configuration.siri.settings", source: "siri.settings", class: "configuration", title: "Siri"}}
	for _, key := range collectKeys(declaration, "com.apple.configuration.siri.settings", "", mapping(document.Content[0], "payloadkeys"), nil, map[*yaml.Node]bool{}) {
		key.source = "siri.settings"
		items = append(items, key)
	}
	catalogue, err := builderCatalogueFor("fixture-revision", items)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, field := range catalogue.Types[0].Fields {
		got[field.Path] = field.RecursesTo
	}
	want := map[string]string{
		"Entries": "", "Entries.Entry": "", "Entries.Entry.Name": "", "Entries.Entry.Folder": "",
		"Entries.Entry.Folder.FolderEntry": "Entries.Entry",
		"Pages":                            "", "Pages.Page": "", "Pages.Page.Pages": "Pages",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("recursion = %#v, want %#v", got, want)
	}
}

func TestBuilderCatalogueKeysOnSchemaFileAndKeepsEveryKey(t *testing.T) {
	catalogue, err := builderCatalogueFor("fixture-revision", builderFixtureItems())
	if err != nil {
		t.Fatal(err)
	}
	if catalogue.Format != builderFormat || catalogue.AppleRevision != "fixture-revision" {
		t.Fatalf("identity = %q %q", catalogue.Format, catalogue.AppleRevision)
	}
	var listed []string
	for _, entry := range catalogue.Types {
		listed = append(listed, entry.Family+"/"+entry.Schema+"="+entry.PayloadType+":"+entry.Class)
	}
	want := []string{
		"declaration/siri.settings=com.apple.configuration.siri.settings:configuration",
		"profile/com.apple.MCX(EnergySaver)=com.apple.MCX:profile",
		"profile/com.apple.MCX(TimeServer)=com.apple.MCX:profile",
		"profile/com.apple.applicationaccess=com.apple.applicationaccess:profile",
	}
	if !reflect.DeepEqual(listed, want) {
		t.Fatalf("types = %#v", listed)
	}
	// Shared payload types keep each schema's own keys, never a union.
	if fields := catalogue.Types[1].Fields; len(fields) != 1 || fields[0].Path != "Sleep" || fields[0].ValueType != "integer" {
		t.Fatalf("energy saver fields = %+v", fields)
	}
	if fields := catalogue.Types[2].Fields; len(fields) != 1 || fields[0].Path != "timeServer" || !fields[0].Required {
		t.Fatalf("time server fields = %+v", fields)
	}
	restrictions := map[string]builderField{}
	var order []string
	for _, field := range catalogue.Types[3].Fields {
		restrictions[field.Path] = field
		order = append(order, field.Path)
	}
	if !reflect.DeepEqual(order, []string{"allowAssistant", "allowCamera", "allowListedAppBundleIDs", "allowListedAppBundleIDs.appAllowlistedBundleID", "forceAirPrintTrustedTLSRequirement"}) {
		t.Fatalf("field order = %#v", order)
	}
	if !restrictions["allowListedAppBundleIDs.appAllowlistedBundleID"].ArrayItem || restrictions["allowListedAppBundleIDs"].ArrayItem {
		t.Fatal("array element marker is wrong")
	}
	if field := restrictions["allowAssistant"]; field.Title != "allowAssistant" || len(field.Support) != 1 || field.Support[0].Deprecated != "26.4" || field.Support[0].Supervised == nil || !*field.Support[0].Supervised {
		t.Fatalf("support facts lost: %+v", field)
	}
	if got := restrictions["allowAssistant"].Replacement; got == nil || *got != (builderReplacement{PayloadType: "com.apple.configuration.siri.settings"}) {
		t.Fatalf("wrapped declarative successor = %+v", got)
	}
	if got := restrictions["allowCamera"].Replacement; got == nil || *got != (builderReplacement{PayloadType: "com.apple.configuration.siri.settings", Key: "Privacy"}) {
		t.Fatalf("keyed declarative successor = %+v", got)
	}
	// Other wording carries no structured successor; the help text stays.
	if field := restrictions["forceAirPrintTrustedTLSRequirement"]; field.Replacement != nil || field.Title != "AirPrint TLS" || !strings.Contains(field.Help, "Something") {
		t.Fatalf("free-text deprecation = %+v", field)
	}
}

func TestBuilderCatalogueRefusesDanglingSuccessorAndDuplicates(t *testing.T) {
	items := builderFixtureItems()
	for index := range items {
		if items[index].path == "allowCamera" {
			items[index].content = "Deprecated: use the `Missing` key in the declarative management `com.apple.configuration.siri.settings` configuration."
		}
	}
	if _, err := builderCatalogueFor("fixture-revision", items); err == nil || !strings.Contains(err.Error(), "missing successor") {
		t.Fatalf("dangling successor key err = %v", err)
	}
	items = builderFixtureItems()
	for index := range items {
		if items[index].path == "allowAssistant" {
			items[index].content = "Deprecated: use the declarative management `com.apple.configuration.absent.settings` configuration."
		}
	}
	if _, err := builderCatalogueFor("fixture-revision", items); err == nil || !strings.Contains(err.Error(), "missing successor") {
		t.Fatalf("dangling successor type err = %v", err)
	}
	items = append(builderFixtureItems(), item{family: families[2], name: "com.apple.MCX", source: "com.apple.MCX(TimeServer)", class: "profile"})
	if _, err := builderCatalogueFor("fixture-revision", items); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate schema err = %v", err)
	}
	if _, err := builderCatalogueFor("fixture-revision", nil); err == nil {
		t.Fatal("an empty schema produced a usable catalogue")
	}
}

func TestBuilderCatalogueRenderIsDeterministicAndOmitsAbsentFacts(t *testing.T) {
	first, err := renderBuilderCatalogue("fixture-revision", builderFixtureItems())
	if err != nil {
		t.Fatal(err)
	}
	reversed := builderFixtureItems()
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}
	second, err := renderBuilderCatalogue("fixture-revision", reversed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("builder catalogue depends on schema walk order")
	}
	var decoded map[string]any
	if err := json.Unmarshal(first, &decoded); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(first), "null") || strings.Contains(string(first), `"AccessRight"`) {
		t.Fatalf("absent metadata leaked into the contract: %s", first)
	}
	explicit := builderSupportRows([]support{{os: "iOS", sharedIPadAllowedScopes: []string{}, supervised: ptrBool(false)}})
	encoded, err := json.Marshal(explicit)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != `[{"OS":"iOS","Supervised":false,"SharedIPadAllowedScopes":[]}]` {
		t.Fatalf("explicit false and empty scopes must survive: %s", encoded)
	}
}

func TestBuilderCatalogueGroupsEveryTypeByClassOrSchema(t *testing.T) {
	items := append(builderFixtureItems(),
		item{family: families[3], name: "com.apple.asset.data", source: "data", class: "asset", title: "Data"},
		item{family: families[3], name: "com.apple.management.properties", source: "properties", class: "management", title: "Properties"},
		item{family: families[3], name: "com.apple.activation.simple", source: "simple", class: "activation", title: "Simple"},
	)
	catalogue, err := builderCatalogueFor("fixture-revision", items)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, entry := range catalogue.Types {
		got[entry.Family+"/"+entry.Schema] = entry.Group
	}
	want := map[string]string{
		"declaration/siri.settings":           "Settings",
		"declaration/data":                    "Assets",
		"declaration/properties":              "Management",
		"declaration/simple":                  "Activations",
		"profile/com.apple.MCX(EnergySaver)":  "Payloads by domain",
		"profile/com.apple.MCX(TimeServer)":   "Payloads by domain",
		"profile/com.apple.applicationaccess": "Payloads by domain",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("groups = %#v", got)
	}
}

// A configuration the table does not place stops generation: nothing ships
// ungrouped, and nothing falls into "Other" by accident.
func TestBuilderCatalogueRefusesATypeWithoutAGroup(t *testing.T) {
	groups, err := defaultBuilderGroups()
	if err != nil {
		t.Fatal(err)
	}
	reduced := builderGroups{byClass: groups.byClass, byConfiguration: map[string]string{}}
	for schema, group := range groups.byConfiguration {
		if schema != "siri.settings" {
			reduced.byConfiguration[schema] = group
		}
	}
	if _, err := builderCatalogueWithGroups("fixture-revision", builderFixtureItems(), reduced); err == nil || !strings.Contains(err.Error(), `"siri.settings" has no picker group`) {
		t.Fatalf("an unplaced configuration err = %v", err)
	}
	missingClass := builderGroups{byClass: map[string]string{"asset": "Assets"}, byConfiguration: groups.byConfiguration}
	if _, err := builderCatalogueWithGroups("fixture-revision", builderFixtureItems(), missingClass); err == nil || !strings.Contains(err.Error(), "has no picker group") {
		t.Fatalf("an unplaced class err = %v", err)
	}
}

func TestBuilderGroupSourceRefusesAmbiguousTables(t *testing.T) {
	classes := `"classGroups":{"activation":"Activations","asset":"Assets","management":"Management","profile":"Payloads by domain"}`
	if _, err := parseBuilderGroups([]byte(`{` + classes + `,"configurationGroups":{"A":["x"]}}`)); err != nil {
		t.Fatalf("minimal table refused: %v", err)
	}
	for name, source := range map[string]string{
		"duplicate schema":        `{` + classes + `,"configurationGroups":{"A":["x"],"B":["x"]}}`,
		"empty group":             `{` + classes + `,"configurationGroups":{"A":[]}}`,
		"reused class group name": `{` + classes + `,"configurationGroups":{"Assets":["x"]}}`,
		"missing class":           `{"classGroups":{"asset":"Assets"},"configurationGroups":{"A":["x"]}}`,
		"configuration by class":  `{` + strings.Replace(classes, `"activation"`, `"configuration":"Oops","activation"`, 1) + `,"configurationGroups":{"A":["x"]}}`,
		"unknown member":          `{` + classes + `,"configurationGroups":{"A":["x"]},"extra":1}`,
		"trailing data":           `{` + classes + `,"configurationGroups":{"A":["x"]}} {}`,
		"padded group name":       `{` + classes + `,"configurationGroups":{" A":["x"]}}`,
		"blank schema":            `{` + classes + `,"configurationGroups":{"A":[""]}}`,
	} {
		if _, err := parseBuilderGroups([]byte(source)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// The committed catalogue is what the reviewed table produces: every type is
// grouped by the table, and the table holds no row for a configuration the
// catalogue lacks. Removing a row from builder_groups.json fails here before
// anyone regenerates.
func TestBuilderGroupSourceMatchesCommittedCatalogue(t *testing.T) {
	groups, err := defaultBuilderGroups()
	if err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(filepath.Join("..", "..", "internal", "mdm", "schema", "builder_catalogue_generated.json"))
	if err != nil {
		t.Fatal(err)
	}
	var committed builderCatalogue
	if err := json.Unmarshal(content, &committed); err != nil {
		t.Fatal(err)
	}
	if len(committed.Types) == 0 {
		t.Fatal("committed catalogue is empty")
	}
	for _, entry := range committed.Types {
		want, err := groups.groupFor(entry.Class, entry.Schema)
		if err != nil {
			t.Errorf("%s/%s: %v", entry.Family, entry.Schema, err)
			continue
		}
		if entry.Group != want {
			t.Errorf("%s/%s committed group %q, table says %q; run go generate", entry.Family, entry.Schema, entry.Group, want)
		}
	}
	if err := groups.checkNoStaleRows(committed); err != nil {
		t.Error(err)
	}
}
