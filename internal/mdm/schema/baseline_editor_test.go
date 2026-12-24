package schema

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func TestBaselineEditorsMatchBrowserAndPinnedLegality(t *testing.T) {
	browser, err := os.ReadFile("../../../web/src/features/mdm-profiles/baseline-editor-descriptors.generated.json")
	if err != nil {
		t.Fatal(err)
	}
	var descriptors map[string]json.RawMessage
	if err := json.Unmarshal(browser, &descriptors); err != nil {
		t.Fatal(err)
	}
	for key, generated := range map[string]json.RawMessage{"passcode": GeneratedPasscodeEditorDescriptor, "diskmanagement": GeneratedDiskManagementEditorDescriptor, "background_tasks": GeneratedBackgroundTasksEditorDescriptor, "extensible_sso": GeneratedExtensibleSSOEditorDescriptor} {
		t.Run(key, func(t *testing.T) {
			var actual, expected any
			if err := json.Unmarshal(generated, &actual); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(descriptors[key], &expected); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(actual, expected) {
				t.Fatal("Go/browser descriptor drift")
			}
			var descriptor struct {
				AppleRevision, PayloadType string
				Support                    []Support
				Fields                     []struct {
					Path, WireKey, ValueType string
					Support                  []Support
				}
			}
			if err := json.Unmarshal(generated, &descriptor); err != nil {
				t.Fatal(err)
			}
			if descriptor.AppleRevision != AppleDeviceManagementRevision || len(descriptor.Fields) == 0 {
				t.Fatal("missing pinned metadata")
			}
			for _, field := range descriptor.Fields {
				found := false
				for _, item := range Items {
					if item.Family == FamilyDeclaration && item.Name == descriptor.PayloadType && item.Path == field.Path {
						found = true
						if !reflect.DeepEqual(item.Support, field.Support) {
							t.Fatalf("support drift for %s", field.Path)
						}
					}
				}
				if !found {
					t.Fatalf("field %s missing from pinned declaration", field.Path)
				}
			}
		})
	}
}

func TestBaselineEditorsRetainBoundsEnumsAndDeprecation(t *testing.T) {
	var passcode struct {
		Fields            []struct{ Path, Minimum, Maximum string }
		DeprecatedProfile struct {
			PayloadType string
			Support     []Support
		}
	}
	if err := json.Unmarshal(GeneratedPasscodeEditorDescriptor, &passcode); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, field := range passcode.Fields {
		if field.Path == "MinimumLength" {
			found = field.Minimum == "0" && field.Maximum == "16"
		}
	}
	if !found {
		t.Fatal("MinimumLength lost Apple numeric bounds")
	}
	if passcode.DeprecatedProfile.PayloadType != "com.apple.mobiledevice.passwordpolicy" {
		t.Fatal("missing legacy passcode profile identity")
	}
	found = false
	for _, support := range passcode.DeprecatedProfile.Support {
		if support.OS == "macOS" {
			found = support.Deprecated == "27.0"
		}
	}
	if !found {
		t.Fatal("missing macOS 27 deprecation")
	}
	var background struct {
		Fields []struct {
			Path     string
			Required bool
			Range    []string
		}
	}
	if err := json.Unmarshal(GeneratedBackgroundTasksEditorDescriptor, &background); err != nil {
		t.Fatal(err)
	}
	found = false
	for _, field := range background.Fields {
		if field.Path == "LaunchdConfigurations.launchd-item.Context" {
			found = field.Required && reflect.DeepEqual(field.Range, []string{"daemon", "agent"})
		}
	}
	if !found {
		t.Fatal("missing nested required context enum")
	}
}
