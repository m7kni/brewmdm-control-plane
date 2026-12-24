package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// The builder contract is frozen (BMC-0181.01; docs/design/mdm-configuration-builder.md).
// These goldens make any change to its shape, or to the schema facts its
// dependants rely on, a deliberate and visible edit. Rewrite them only with
// -update-builder-golden, and record why in the design doc.
var updateBuilderGolden = flag.Bool("update-builder-golden", false, "rewrite the frozen MDM builder contract goldens")

func compareBuilderGolden(t *testing.T, name string, value any) {
	t.Helper()
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("testdata", name)
	if *updateBuilderGolden {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, buffer.Bytes(), 0o644); err != nil { // #nosec G306 -- committed golden fixture.
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path) // #nosec G304 -- fixed golden name under this package's testdata.
	if err != nil {
		t.Fatalf("read frozen builder golden %s: %v", path, err)
	}
	if !bytes.Equal(want, buffer.Bytes()) {
		t.Fatalf("frozen builder contract %s changed; a change is deliberate: update docs/design/mdm-configuration-builder.md and rerun with -update-builder-golden.\n%s", name, firstDifference(want, buffer.Bytes()))
	}
}

// firstDifference reports the first line pair that actually differs, cut to
// a window around the first differing byte so a long line stays readable.
func firstDifference(want, got []byte) string {
	wantLines, gotLines := strings.Split(string(want), "\n"), strings.Split(string(got), "\n")
	for index := 0; index < max(len(wantLines), len(gotLines)); index++ {
		var left, right string
		if index < len(wantLines) {
			left = wantLines[index]
		}
		if index < len(gotLines) {
			right = gotLines[index]
		}
		if left == right && index < len(wantLines) && index < len(gotLines) {
			continue
		}
		offset := 0
		for offset < len(left) && offset < len(right) && left[offset] == right[offset] {
			offset++
		}
		window := func(line string) string {
			from, to := max(0, offset-100), min(len(line), offset+100)
			return line[from:to]
		}
		return fmt.Sprintf("first difference at line %d, column %d:\n- %s\n+ %s", index+1, offset+1, window(left), window(right))
	}
	return "no difference"
}

// builderShape describes every JSON member of the contract types: name, Go
// kind and whether it is omitted when empty. Renaming, adding, removing or
// retyping a member changes it.
func builderShape(root reflect.Type) map[string][]string {
	shapes := map[string][]string{}
	var visit func(reflect.Type)
	visit = func(current reflect.Type) {
		for current.Kind() == reflect.Pointer || current.Kind() == reflect.Slice {
			current = current.Elem()
		}
		if current.Kind() != reflect.Struct || shapes[current.Name()] != nil {
			return
		}
		members := []string{}
		shapes[current.Name()] = members
		for index := 0; index < current.NumField(); index++ {
			field := current.Field(index)
			tag := field.Tag.Get("json")
			name, options, _ := strings.Cut(tag, ",")
			members = append(members, name+":"+field.Type.String()+map[bool]string{true: ",omitempty", false: ""}[options == "omitempty"])
			visit(field.Type)
		}
		shapes[current.Name()] = members
	}
	visit(root)
	return shapes
}

func TestBuilderContractShapeIsFrozen(t *testing.T) {
	shape := map[string]any{
		"format":     BuilderFormat,
		"catalogue":  builderShape(reflect.TypeOf(BuilderCatalogue{})),
		"descriptor": builderShape(reflect.TypeOf(BuilderDescriptor{})),
		"families":   builderClasses,
	}
	compareBuilderGolden(t, "builder_contract_v1.shape.golden.json", shape)
}

func TestBuilderCatalogueLoadsEveryGeneratedType(t *testing.T) {
	catalogue, err := LoadBuilderCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	if catalogue.Format != BuilderFormat || catalogue.AppleRevision != AppleDeviceManagementRevision {
		t.Fatalf("catalogue identity = %q %q", catalogue.Format, catalogue.AppleRevision)
	}
	// Every generated declaration and profile payload root is authorable from
	// the catalogue; nothing is filtered by product policy here.
	roots := map[string]bool{}
	for _, item := range Items {
		if item.Path == "" && (item.Family == FamilyDeclaration || item.Family == FamilyProfile) {
			roots[string(item.Family)+"\x00"+item.Name] = true
		}
	}
	listed := map[string]bool{}
	for _, entry := range catalogue.Types {
		listed[entry.Family+"\x00"+entry.PayloadType] = true
		descriptor, found, err := LookupBuilderDescriptor(entry.Family, entry.Schema)
		if err != nil || !found || descriptor.Type.Schema != entry.Schema || len(descriptor.Type.Fields) != entry.FieldCount {
			t.Fatalf("descriptor %s/%s found=%t err=%v", entry.Family, entry.Schema, found, err)
		}
	}
	for root := range roots {
		// Apple's DeclarationBase schema (declaration type "any") is the
		// envelope common to all declarations, not an authorable type.
		if !listed[root] && root != "declaration\x00any" {
			t.Errorf("generated type %q has no builder entry", strings.ReplaceAll(root, "\x00", "/"))
		}
	}
	if _, found, err := LookupBuilderDescriptor(BuilderFamilyDeclaration, "com.apple.applicationaccess"); err != nil || found {
		t.Fatalf("a profile schema resolved under the declaration family: found=%t err=%v", found, err)
	}
}

// The picker groups its rows by the generated group (BMC-0401). Every type
// carries one, the picker row and the form read agree, and a family never
// shares a group name with another family's class: "Payloads by domain" holds
// profiles only, and a declaration group never holds a profile.
func TestBuilderEveryTypeHasAPickerGroup(t *testing.T) {
	catalogue, err := LoadBuilderCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	classGroups := map[string]string{}
	groupFamilies := map[string]map[string]bool{}
	for _, entry := range catalogue.Types {
		if strings.TrimSpace(entry.Group) == "" || entry.Group != strings.TrimSpace(entry.Group) {
			t.Errorf("%s/%s has group %q", entry.Family, entry.Schema, entry.Group)
		}
		descriptor, _, err := LookupBuilderDescriptor(entry.Family, entry.Schema)
		if err != nil || descriptor.Type.Group != entry.Group {
			t.Errorf("%s/%s descriptor group %q, picker group %q, err %v", entry.Family, entry.Schema, descriptor.Type.Group, entry.Group, err)
		}
		if groupFamilies[entry.Group] == nil {
			groupFamilies[entry.Group] = map[string]bool{}
		}
		groupFamilies[entry.Group][entry.Family] = true
		// Every non-configuration class sits in exactly one group.
		if entry.Class != "configuration" {
			if previous, seen := classGroups[entry.Class]; seen && previous != entry.Group {
				t.Errorf("class %s is split across groups %q and %q", entry.Class, previous, entry.Group)
			}
			classGroups[entry.Class] = entry.Group
		}
	}
	for group, families := range groupFamilies {
		if len(families) != 1 {
			t.Errorf("group %q mixes families %v", group, families)
		}
	}
	if groupFamilies["Payloads by domain"]["profile"] != true {
		t.Error("profile payloads are not grouped under the mock's Payloads by domain")
	}
}

func supportFromBuilder(row BuilderSupport) Support {
	support := Support{OS: row.OS, Introduced: row.Introduced, Deprecated: row.Deprecated, Removed: row.Removed, DeviceChannel: row.DeviceChannel, UserChannel: row.UserChannel, UserEnrollmentMode: row.UserEnrollmentMode, AllowedEnrollments: row.AllowedEnrollments, AllowedScopes: row.AllowedScopes, Supervised: row.Supervised, RequiresADE: row.RequiresADE, SharedIPadMode: row.SharedIPadMode, SharedIPadDeviceChannel: row.SharedIPadDeviceChannel, SharedIPadUserChannel: row.SharedIPadUserChannel}
	if row.SharedIPadAllowedScopes != nil {
		support.SharedIPadAllowedScopes = *row.SharedIPadAllowedScopes
	}
	return support
}

func comparableSupport(rows []Support) string {
	normalised := make([]Support, 0, len(rows))
	for _, row := range rows {
		// Only the validation table carries the access right and the copy limit.
		row.AccessRight = ""
		row.Multiple = nil
		if row.SharedIPadAllowedScopes != nil && len(row.SharedIPadAllowedScopes) == 0 {
			row.SharedIPadAllowedScopes = []string{}
		}
		normalised = append(normalised, row)
	}
	encoded, _ := json.Marshal(normalised)
	return string(encoded)
}

// Each builder support row must agree with its exact canonical validation
// identity (family, schema file, wire payload type and path). Shared wire types
// never substitute the first variant's facts; any divergence fails this contract.
func TestBuilderSupportAgreesWithValidationTable(t *testing.T) {
	type itemKey struct{ family, name, schema, path string }
	authority := map[itemKey]string{}
	for _, item := range Items {
		if item.Family != FamilyDeclaration && item.Family != FamilyProfile {
			continue
		}
		key := itemKey{string(item.Family), item.Name, item.Schema, item.Path}
		if _, seen := authority[key]; seen {
			t.Fatalf("duplicate canonical validation row: %+v", key)
		}
		authority[key] = comparableSupport(item.Support)
	}
	catalogue, err := LoadBuilderCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	type divergence struct {
		Item        string `json:"item"`
		Builder     string `json:"builder"`
		ValidateKey string `json:"validateKey"`
	}
	divergent := []divergence{}
	for _, summary := range catalogue.Types {
		descriptor, _, err := LookupBuilderDescriptor(summary.Family, summary.Schema)
		if err != nil {
			t.Fatal(err)
		}
		check := func(path string, rows []BuilderSupport) {
			converted := make([]Support, 0, len(rows))
			for _, row := range rows {
				converted = append(converted, supportFromBuilder(row))
			}
			want, ok := authority[itemKey{summary.Family, summary.PayloadType, summary.Schema, path}]
			if !ok {
				t.Errorf("%s/%s %q has no validation row", summary.Family, summary.Schema, path)
				return
			}
			checked++
			if got := comparableSupport(converted); got != want {
				divergent = append(divergent, divergence{Item: summary.Family + "/" + summary.Schema + " " + path, Builder: got, ValidateKey: want})
			}
		}
		check("", descriptor.Type.Support)
		for _, field := range descriptor.Type.Fields {
			check(field.Path, field.Support)
		}
	}
	if checked == 0 {
		t.Fatal("no builder support rows were compared")
	}
	for _, entry := range divergent {
		t.Errorf("%s diverges from its canonical validation row", entry.Item)
	}
	// The former first-match divergence fixture is now empty. Keep it pinned
	// so the intentional correction is visible in the frozen contract.
	sort.Slice(divergent, func(i, j int) bool { return divergent[i].Item < divergent[j].Item })
	compareBuilderGolden(t, "builder_validation_divergence_v1.golden.json", divergent)
}

// Dependants (BMC-0135.09 iOS restrictions and profile-only controls;
// BMC-0241 productivity and privacy declarations) build on these schemas.
var builderDependantSchemas = map[string][]string{
	"BMC-0135.09": {
		"profile/com.apple.applicationaccess", "profile/com.apple.domains", "profile/com.apple.app.lock", "profile/com.apple.homescreenlayout",
		"profile/com.apple.webClip.managed", "profile/com.apple.notificationsettings", "profile/com.apple.proxy.http.global", "profile/com.apple.webcontent-filter",
		"profile/com.apple.cellular", "profile/com.apple.font", "profile/com.apple.airprint", "profile/com.apple.airplay", "profile/com.apple.shareddeviceconfiguration",
		"profile/com.apple.mobiledevice.passwordpolicy", "profile/com.apple.dnsProxy.managed", "profile/com.apple.dnsSettings.managed", "profile/com.apple.relay.managed",
	},
	"BMC-0241": {
		"declaration/intelligence.settings", "declaration/external-intelligence.settings", "declaration/siri.settings", "declaration/keyboard.settings",
		"declaration/safari.settings", "declaration/safari.bookmarks", "declaration/safari.extensions.settings",
		"declaration/screensharing.connection", "declaration/screensharing.connection.group", "declaration/screensharing.host.settings",
		"declaration/content-cache.settings", "declaration/migration-assistant.settings", "declaration/math.settings", "declaration/accessibility.settings",
	},
}

type builderPlatformFacts struct {
	Introduced string `json:"introduced,omitempty"`
	Deprecated string `json:"deprecated,omitempty"`
	Removed    string `json:"removed,omitempty"`
	Supervised *bool  `json:"supervised,omitempty"`
}

type builderDeprecatedKey struct {
	Path        string              `json:"path"`
	Deprecated  map[string]string   `json:"deprecated"`
	Replacement *BuilderReplacement `json:"replacement,omitempty"`
}

type builderDependantFacts struct {
	PayloadType string                          `json:"payloadType"`
	Class       string                          `json:"class"`
	Title       string                          `json:"title"`
	FieldCount  int                             `json:"fieldCount"`
	Platforms   map[string]builderPlatformFacts `json:"platforms"`
	Replacement *BuilderReplacement             `json:"replacement,omitempty"`
	// IOSSupervisedKeys lists the supervised-only items on an iPhone; "" is
	// the payload root itself.
	IOSSupervisedKeys []string               `json:"iOSSupervisedKeys"`
	DeprecatedKeys    []builderDeprecatedKey `json:"deprecatedKeys"`
}

// supervisedOnlyOnIOS asks the validator itself, never a re-derivation: the
// item (payload root when path is empty) passes for a supervised iPhone and is
// refused for supervision on an unsupervised one at the same OS version. Apple
// expresses this as Supervised for profile keys and as allowed-enrollments for
// declarations; the console shows both, and ValidateKey stays the authority.
func supervisedOnlyOnIOS(family Family, payloadType, path string, rows []BuilderSupport) bool {
	version := "27.0"
	for _, row := range rows {
		if row.OS != "iOS" {
			continue
		}
		if row.Introduced == "" || row.Introduced == "n/a" {
			return false
		}
		if compareVersion(row.Introduced, version) > 0 {
			version = row.Introduced
		}
	}
	target := Target{OS: "iOS", OSVersion: version, Channel: "device", Scope: "system", Platform: "ios", ModelFamily: "iPhone", SupervisionKnown: true}
	supervised, unsupervised := target, target
	supervised.Enrollment, supervised.Supervised = "supervised", true
	unsupervised.Enrollment = "device"
	return ValidateKey(family, payloadType, path, supervised) == nil && errors.Is(ValidateKey(family, payloadType, path, unsupervised), ErrSupervisionRequired)
}

func TestBuilderDependantFactsAreFrozen(t *testing.T) {
	result := map[string]map[string]builderDependantFacts{}
	for task, schemas := range builderDependantSchemas {
		result[task] = map[string]builderDependantFacts{}
		for _, reference := range schemas {
			family, schemaName, _ := strings.Cut(reference, "/")
			descriptor, found, err := LookupBuilderDescriptor(family, schemaName)
			if err != nil || !found {
				t.Fatalf("%s depends on %s: found=%t err=%v", task, reference, found, err)
			}
			entry := descriptor.Type
			facts := builderDependantFacts{PayloadType: entry.PayloadType, Class: entry.Class, Title: entry.Title, FieldCount: len(entry.Fields), Platforms: map[string]builderPlatformFacts{}, Replacement: entry.Replacement, IOSSupervisedKeys: []string{}, DeprecatedKeys: []builderDeprecatedKey{}}
			for _, row := range entry.Support {
				if row.OS == "iOS" || row.OS == "macOS" {
					facts.Platforms[row.OS] = builderPlatformFacts{Introduced: row.Introduced, Deprecated: row.Deprecated, Removed: row.Removed, Supervised: row.Supervised}
				}
			}
			if supervisedOnlyOnIOS(Family(family), entry.PayloadType, "", entry.Support) {
				facts.IOSSupervisedKeys = append(facts.IOSSupervisedKeys, "")
			}
			for _, field := range entry.Fields {
				if supervisedOnlyOnIOS(Family(family), entry.PayloadType, field.Path, field.Support) {
					facts.IOSSupervisedKeys = append(facts.IOSSupervisedKeys, field.Path)
				}
				deprecated := map[string]string{}
				for _, row := range field.Support {
					if (row.OS == "iOS" || row.OS == "macOS") && row.Deprecated != "" && row.Introduced != "n/a" {
						deprecated[row.OS] = row.Deprecated
					}
				}
				if len(deprecated) > 0 || field.Replacement != nil {
					facts.DeprecatedKeys = append(facts.DeprecatedKeys, builderDeprecatedKey{Path: field.Path, Deprecated: deprecated, Replacement: field.Replacement})
				}
			}
			sort.Strings(facts.IOSSupervisedKeys)
			result[task][reference] = facts
		}
	}
	compareBuilderGolden(t, "builder_dependants_v1.golden.json", result)
}

func validBuilderDocument(t *testing.T) []byte {
	t.Helper()
	document := map[string]any{"format": BuilderFormat, "appleRevision": AppleDeviceManagementRevision, "types": []any{
		map[string]any{"family": "declaration", "schema": "passcode.settings", "payloadType": "com.apple.configuration.passcode.settings", "class": "configuration", "group": "Security", "title": "Passcode", "help": "", "support": []any{map[string]any{"OS": "macOS", "Introduced": "14.0"}}, "fields": []any{
			map[string]any{"path": "A", "wireKey": "A", "title": "A", "help": "", "valueType": "boolean", "required": false, "support": []any{}},
			map[string]any{"path": "B", "wireKey": "B", "title": "B", "help": "", "valueType": "integer", "required": true, "support": []any{}},
		}},
	}}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestBuilderDecodeRefusesContractDrift(t *testing.T) {
	if _, err := decodeBuilderDocument(validBuilderDocument(t)); err != nil {
		t.Fatalf("valid document refused: %v", err)
	}
	cases := map[string]func(string) string{
		"unknown member": func(s string) string { return strings.Replace(s, `"required":true`, `"required":true,"widget":"x"`, 1) },
		"other format":   func(s string) string { return strings.Replace(s, BuilderFormat, "brewmdm.mdm-builder/v2", 1) },
		"other revision": func(s string) string {
			return strings.Replace(s, AppleDeviceManagementRevision, "0000000000000000000000000000000000000000", 1)
		},
		"unknown class":     func(s string) string { return strings.Replace(s, `"class":"configuration"`, `"class":"profile"`, 1) },
		"unsorted fields":   func(s string) string { return strings.Replace(s, `"path":"B"`, `"path":"0"`, 1) },
		"missing support":   func(s string) string { return strings.Replace(s, `"support":[],"title":"A"`, `"title":"A"`, 1) },
		"trailing document": func(s string) string { return s + `{}` },
		"missing group":     func(s string) string { return strings.Replace(s, `"group":"Security",`, "", 1) },
		"blank group":       func(s string) string { return strings.Replace(s, `"group":"Security"`, `"group":" "`, 1) },
		"padded group":      func(s string) string { return strings.Replace(s, `"group":"Security"`, `"group":"Security "`, 1) },
	}
	for name, mutate := range cases {
		mutated := mutate(string(validBuilderDocument(t)))
		if mutated == string(validBuilderDocument(t)) {
			t.Fatalf("%s: mutation did not apply", name)
		}
		if _, err := decodeBuilderDocument([]byte(mutated)); !errors.Is(err, ErrBuilderCatalogueInvalid) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	duplicate := strings.Replace(string(validBuilderDocument(t)), `"types":[`, `"types":[{"family":"declaration","schema":"passcode.settings","payloadType":"x","class":"configuration","group":"Security","title":"","help":"","support":[],"fields":[]},`, 1)
	if _, err := decodeBuilderDocument([]byte(duplicate)); !errors.Is(err, ErrBuilderCatalogueInvalid) {
		t.Errorf("duplicate schema: err = %v", err)
	}
}

// The runtime types and the generator emit one shape: re-encoding the decoded
// catalogue reproduces the generated bytes exactly, so neither side can add,
// drop or reorder a member without failing here.
func TestBuilderCatalogueRoundTripsGeneratedBytes(t *testing.T) {
	index, err := loadBuilderIndex()
	if err != nil {
		t.Fatal(err)
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", " ")
	if err := encoder.Encode(index.document); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buffer.Bytes(), builderCatalogueJSON) {
		t.Fatalf("runtime builder types do not reproduce the generated catalogue: %s", firstDifference(builderCatalogueJSON, buffer.Bytes()))
	}
}

func compareBuilderGoldenText(t *testing.T, name string, lines []string) {
	t.Helper()
	content := []byte(strings.Join(lines, "\n") + "\n")
	path := filepath.Join("testdata", name)
	if *updateBuilderGolden {
		if err := os.WriteFile(path, content, 0o644); err != nil { // #nosec G306 -- committed golden fixture.
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path) // #nosec G304 -- fixed golden name under this package's testdata.
	if err != nil {
		t.Fatalf("read frozen builder golden %s: %v", path, err)
	}
	if !bytes.Equal(want, content) {
		wantLines := strings.Split(string(want), "\n")
		for index, line := range lines {
			if index >= len(wantLines) || wantLines[index] != line {
				previous := ""
				if index < len(wantLines) {
					previous = wantLines[index]
				}
				t.Fatalf("frozen builder contract %s changed at line %d; a change is deliberate: update docs/design/mdm-configuration-builder.md and rerun with -update-builder-golden.\n- %s\n+ %s", name, index+1, previous, line)
			}
		}
		t.Fatalf("frozen builder contract %s lost lines after line %d", name, len(lines))
	}
}

// Every schema file, its payload type, class and key count, plus the total:
// losing a variant or a key fails here even when the payload type survives.
func TestBuilderCoveragePerSchemaIsFrozen(t *testing.T) {
	catalogue, err := LoadBuilderCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	lines := []string{fmt.Sprintf("types %d", len(catalogue.Types))}
	for _, entry := range catalogue.Types {
		line := fmt.Sprintf("%s/%s %s %s fields=%d", entry.Family, entry.Schema, entry.PayloadType, entry.Class, entry.FieldCount)
		if entry.Replacement != nil {
			encoded, _ := json.Marshal(entry.Replacement)
			line += " replacement=" + string(encoded)
		}
		lines = append(lines, line)
	}
	compareBuilderGoldenText(t, "builder_coverage_v1.golden.txt", lines)
}

// Every key's value facts: wire key (Apple keys are case-sensitive, and 36
// are dotted wire keys that differ from the last path segment), kind,
// required, array element, default, bounds, enumerated values and named
// successor. These drive the generated form and its client-side
// hints, so a generator change that alters any of them is a visible diff.
func TestBuilderValueFactsAreFrozen(t *testing.T) {
	catalogue, err := LoadBuilderCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	lines := []string{}
	for _, summary := range catalogue.Types {
		descriptor, _, err := LookupBuilderDescriptor(summary.Family, summary.Schema)
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range descriptor.Type.Fields {
			wire, _ := json.Marshal(field.WireKey)
			line := summary.Family + "/" + summary.Schema + " " + field.Path + " wire=" + string(wire) + " " + field.ValueType
			if field.Required {
				line += " required"
			}
			if field.ArrayItem {
				line += " item"
			}
			if field.Default != "" {
				encoded, _ := json.Marshal(field.Default)
				line += " default=" + string(encoded)
			}
			if field.Minimum != "" {
				line += " min=" + field.Minimum
			}
			if field.Maximum != "" {
				line += " max=" + field.Maximum
			}
			if len(field.Range) > 0 {
				encoded, _ := json.Marshal(field.Range)
				line += " range=" + string(encoded)
			}
			if field.Replacement != nil {
				encoded, _ := json.Marshal(field.Replacement)
				line += " replacement=" + string(encoded)
			}
			lines = append(lines, line)
		}
	}
	compareBuilderGoldenText(t, "builder_value_facts_v1.golden.txt", lines)
}

// Results never share memory with the cached catalogue.
func TestBuilderReadsReturnIndependentCopies(t *testing.T) {
	const family, schemaName = BuilderFamilyProfile, "com.apple.applicationaccess"
	first, _, err := LookupBuilderDescriptor(family, schemaName)
	if err != nil {
		t.Fatal(err)
	}
	pristine, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	for index := range first.Type.Fields {
		field := &first.Type.Fields[index]
		field.Path = "mutated"
		if len(field.Range) > 0 {
			field.Range[0] = "mutated"
		}
		for row := range field.Support {
			field.Support[row].OS = "mutated"
			if field.Support[row].Supervised != nil {
				*field.Support[row].Supervised = !*field.Support[row].Supervised
			}
			if len(field.Support[row].AllowedEnrollments) > 0 {
				field.Support[row].AllowedEnrollments[0] = "mutated"
			}
		}
		if field.Replacement != nil {
			field.Replacement.PayloadType = "mutated"
		}
	}
	first.Type.Support[0].OS = "mutated"
	catalogue, err := LoadBuilderCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	for index := range catalogue.Types {
		for row := range catalogue.Types[index].Support {
			catalogue.Types[index].Support[row].OS = "mutated"
		}
	}
	second, _, err := LookupBuilderDescriptor(family, schemaName)
	if err != nil {
		t.Fatal(err)
	}
	again, err := json.Marshal(second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pristine, again) {
		t.Fatal("mutating a returned descriptor or catalogue changed the cached catalogue")
	}
}
