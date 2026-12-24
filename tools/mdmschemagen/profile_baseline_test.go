package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestProfileBaselineMetadataAndArrayPositions(t *testing.T) {
	const source = `payloadkeys:
- key: Rules
  type: <array>
  presence: required
  subkeys:
  - key: Rule
    type: <dictionary>
    subkeys:
    - key: RuleType
      type: <string>
      presence: required
      rangelist: [BundleIdentifier, Label]
    - key: AlertType
      type: <integer>
      rangelist: [0, 1, 2]
      default: 1
- key: LiteralRule
  type: <dictionary>
  subkeys:
  - key: Rule
    type: <string>
`
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(source), &document); err != nil {
		t.Fatal(err)
	}
	var items []item
	for _, editor := range profileBaselineEditors {
		if _, err := namedEditorDescriptor("revision", "profile", editor.payloadType, nil); err == nil {
			t.Fatal("missing source succeeded")
		}
		deviceChannel, userChannel := true, false
		parent := []support{{os: "macOS", introduced: "13.0", deviceChannel: &deviceChannel, userChannel: &userChannel}}
		items = append(items, item{family: families[2], name: editor.payloadType, support: parent})
		fields := collectKeys(families[2], editor.payloadType, "", mapping(document.Content[0], "payloadkeys"), parent, map[*yaml.Node]bool{})
		items = append(items, fields...)
		if got := profileArrayItemPaths(editor.payloadType, items); !reflect.DeepEqual(got, map[string]bool{"Rules.Rule": true}) {
			t.Fatalf("array metadata inferred from spelling: %v", got)
		}
		descriptor, err := namedEditorDescriptor("revision", "profile", editor.payloadType, items)
		if err != nil {
			t.Fatal(err)
		}
		rows := descriptor["fields"].([]map[string]any)
		for _, row := range rows {
			if row["path"] == "Rules.Rule.AlertType" && (!reflect.DeepEqual(row["range"], []string{"0", "1", "2"}) || row["valueType"] != "integer" || row["default"] != "1") {
				t.Fatalf("integer enum lost: %v", row)
			}
		}
	}
	directory := t.TempDir()
	browser := filepath.Join(directory, "browser.json")
	if err := writeProfileBaselineEditors("revision", items, directory, browser); err != nil {
		t.Fatal(err)
	}
	first := map[string]string{}
	for _, editor := range profileBaselineEditors {
		// #nosec G304 -- fixed editor names beneath this test's temporary directory.
		data, err := os.ReadFile(filepath.Join(directory, editor.key+"_editor_generated.go"))
		if err != nil {
			t.Fatal(err)
		}
		first[editor.key] = string(data)
	}
	// #nosec G304 -- browser is a fixed filename beneath this test's temporary directory.
	data, err := os.ReadFile(browser)
	if err != nil {
		t.Fatal(err)
	}
	var descriptors map[string]any
	if err := json.Unmarshal(data, &descriptors); err != nil || len(descriptors) != 4 {
		t.Fatalf("browser descriptors: %v %v", descriptors, err)
	}
	if err := writeProfileBaselineEditors("revision", items, directory, browser); err != nil {
		t.Fatal(err)
	}
	for _, editor := range profileBaselineEditors {
		// #nosec G304 -- fixed editor names beneath this test's temporary directory.
		data, err := os.ReadFile(filepath.Join(directory, editor.key+"_editor_generated.go"))
		if err != nil || string(data) != first[editor.key] {
			t.Fatalf("nondeterministic %s: %v", editor.key, err)
		}
	}
}
