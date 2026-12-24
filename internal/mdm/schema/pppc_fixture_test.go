package schema

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestPPPCBrowserFixtureMatchesCurrentGeneratedDescriptor(t *testing.T) {
	raw, err := os.ReadFile("../../../web/e2e/fixtures/pppc-editor-descriptor.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture PPPCEditorDescriptor
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(fixture, GeneratedPPPCEditorDescriptor) {
		t.Fatal("browser fixture diverged from the pinned generated descriptor")
	}
	if fixture.AppleRevision != AppleDeviceManagementRevision {
		t.Fatal("PPPC descriptor downgraded the current Apple schema")
	}
}

func TestPPPCGeneratedServiceConstraints(t *testing.T) {
	receivers := 0
	for _, field := range GeneratedPPPCEditorDescriptor.Fields {
		parts := strings.Split(field.Path, ".")
		if len(parts) != 4 || parts[0] != "Services" || parts[2] != "IdentityDict" {
			continue
		}
		service := parts[1]
		if strings.HasPrefix(field.WireKey, "AEReceiver") {
			receivers++
			if service != "AppleEvents" || !field.Required {
				t.Errorf("invalid receiver descriptor: %s required=%t", field.Path, field.Required)
			}
		}
		if field.WireKey != "Authorization" {
			continue
		}
		standardUser := service == "ListenEvent" || service == "ScreenCapture"
		if slices.Contains(field.Range, "AllowStandardUserToSetSystemService") != standardUser {
			t.Errorf("invalid standard-user range for %s: %v", service, field.Range)
		}
		canGrant := service != "Camera" && service != "Microphone" && !standardUser
		if slices.Contains(field.Range, "Allow") != canGrant || !slices.Contains(field.Range, "Deny") {
			t.Errorf("invalid authorization range for %s: %v", service, field.Range)
		}
	}
	if receivers != 3 {
		t.Errorf("receiver fields=%d want=3", receivers)
	}
}
