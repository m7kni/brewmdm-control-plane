package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestBaselineExtensibleSSOScalarArrays(t *testing.T) {
	const payloadType = "com.apple.configuration.extensible-sso"
	const source = `payloadkeys:
- key: ExtensionComposedIdentifier
  type: <string>
  presence: required
- key: PlatformSSO
  type: <dictionary>
  subkeys:
  - key: Policies
    type: <dictionary>
    subkeys:
    - key: FileVault
      type: <array>
      subkeys:
      - key: policy
        type: <string>
        presence: required
        rangelist: [RequireTouchID, RequireAuthentication]
`
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(source), &document); err != nil {
		t.Fatal(err)
	}
	parent := []support{{os: "macOS", introduced: "27.0", allowedEnrollments: []string{"supervised"}, allowedScopes: []string{"system"}}}
	items := []item{{family: families[3], name: payloadType, support: parent}, {family: families[2], name: "com.apple.mobiledevice.passwordpolicy"}}
	items = append(items, collectKeys(families[3], payloadType, "", mapping(document.Content[0], "payloadkeys"), parent, map[*yaml.Node]bool{})...)
	// Other registered editors need only a root and a field for this fixture.
	for _, editor := range baselineEditors {
		if editor.payloadType != payloadType {
			items = append(items, item{family: families[3], name: editor.payloadType}, item{family: families[3], name: editor.payloadType, path: "Fixture", wireName: "Fixture", valueType: "<string>"})
		}
	}
	output := filepath.Join(t.TempDir(), "browser.json")
	if err := writeBaselineEditors("fixture-revision", items, "", output); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(output) // #nosec G304 -- output is the fixed generator fixture file inside t.TempDir().
	if err != nil {
		t.Fatal(err)
	}
	var descriptors map[string]struct {
		PayloadType string `json:"payloadType"`
		Fields      []struct {
			Path, ValueType string
			Required        bool
			Range           []string
		}
	}
	if err := json.Unmarshal(data, &descriptors); err != nil {
		t.Fatal(err)
	}
	descriptor, ok := descriptors["extensible_sso"]
	if !ok {
		t.Fatal("extensible SSO is missing from generated browser contract")
	}
	if descriptor.PayloadType != payloadType {
		t.Fatal("wrong declaration type")
	}
	fields := map[string]struct {
		ValueType string
		Required  bool
		Range     []string
	}{}
	for _, field := range descriptor.Fields {
		fields[field.Path] = struct {
			ValueType string
			Required  bool
			Range     []string
		}{field.ValueType, field.Required, field.Range}
	}
	if fields["ExtensionComposedIdentifier"].Required != true || fields["PlatformSSO"].ValueType != "dictionary" || fields["PlatformSSO.Policies.FileVault"].ValueType != "array" || fields["PlatformSSO.Policies.FileVault.policy"].ValueType != "string" || !reflect.DeepEqual(fields["PlatformSSO.Policies.FileVault.policy"].Range, []string{"RequireTouchID", "RequireAuthentication"}) {
		t.Fatalf("lost nested shape, presence or scalar item enum: %+v", fields)
	}
}

func TestBaselineDescriptorExpandsFieldsAndNumericBounds(t *testing.T) {
	const source = `payloadkeys:
- key: Rules
  title: Rules title
  type: <dictionary>
  subkeys:
  - key: MinimumLength
    title: Minimum length
    type: <integer>
    presence: required
    range: {min: 0, max: 16}
    default: 0
    content: Pinned help
`
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(source), &document); err != nil {
		t.Fatal(err)
	}
	for _, editor := range baselineEditors {
		t.Run(editor.key, func(t *testing.T) {
			if _, err := baselineDescriptor("revision", editor.payloadType, nil); err == nil {
				t.Fatal("missing source succeeded")
			}
			parent := []support{{os: "macOS", introduced: "15.0", allowedEnrollments: []string{"supervised"}, allowedScopes: []string{"system"}}}
			items := []item{{family: families[3], name: editor.payloadType, support: parent}, {family: families[2], name: "com.apple.mobiledevice.passwordpolicy", support: []support{{os: "macOS", deprecated: "27.0"}}}}
			items = append(items, collectKeys(families[3], editor.payloadType, "", mapping(document.Content[0], "payloadkeys"), parent, map[*yaml.Node]bool{})...)
			descriptor, err := baselineDescriptor("revision", editor.payloadType, items)
			if err != nil {
				t.Fatal(err)
			}
			encoded, _ := json.Marshal(descriptor)
			again, err := baselineDescriptor("revision", editor.payloadType, items)
			if err != nil {
				t.Fatal(err)
			}
			repeated, _ := json.Marshal(again)
			if string(encoded) != string(repeated) {
				t.Fatal("nondeterministic descriptor")
			}
			fields := descriptor["fields"].([]map[string]any)
			leaf := fields[1]
			for key, want := range map[string]any{"path": "Rules.MinimumLength", "title": "Minimum length", "help": "Pinned help", "minimum": "0", "maximum": "16", "default": "0", "required": true} {
				if !reflect.DeepEqual(leaf[key], want) {
					t.Fatalf("%s=%v want=%v", key, leaf[key], want)
				}
			}
			if !reflect.DeepEqual(leaf["support"], editorSupport(parent)) {
				t.Fatal("inherited target support lost")
			}
		})
	}
}
