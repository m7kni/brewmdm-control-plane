package profiles

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func TestFileVaultDescriptorCustodyAvailabilityAndIsolation(t *testing.T) {
	fixture, err := os.ReadFile("../../../web/e2e/fixtures/filevault-editor-descriptor.json")
	if err != nil {
		t.Fatal(err)
	}
	var browser, generated any
	if json.Unmarshal(fixture, &browser) != nil || json.Unmarshal(schema.GeneratedFileVaultEditorDescriptor, &generated) != nil || !reflect.DeepEqual(browser, generated) {
		t.Fatal("browser fixture differs from the pinned generated FileVault descriptor")
	}
	target := schema.Target{OS: "macOS", OSVersion: "26.0", Channel: "device", Enrollment: "device", Scope: "system"}
	response, err := fileVaultEditorSchema(target)
	if err != nil {
		t.Fatal(err)
	}
	fields := response["fields"].([]fileVaultEditorField)
	if len(fields) != 4 {
		t.Fatal("editable custody boundary changed")
	}
	for _, field := range fields {
		if !field.Available || field.Title == "" || field.Help == "" {
			t.Fatalf("incomplete generated field: %+v", field)
		}
		if field.Path == "EncryptCertPayloadUUID" || field.Path == "OutputPath" {
			t.Fatal("server-owned custody field exposed")
		}
		if field.InputKey == "deferForceAtUserLoginMaxBypassAttempts" && (field.Minimum != "-1" || field.Maximum != "9999") {
			t.Fatal("pinned scalar bounds were lost")
		}
	}
	// A returned pointer must never be an alias into the generated descriptor.
	*fields[0].Support[1].DeviceChannel = false
	again, err := fileVaultEditorSchema(target)
	if err != nil || !again["fields"].([]fileVaultEditorField)[0].Available || !*again["fields"].([]fileVaultEditorField)[0].Support[1].DeviceChannel {
		t.Fatal("response mutation contaminated subsequent descriptors")
	}
	target.Channel, target.Scope = "user", "user"
	unavailable, err := fileVaultEditorSchema(target)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range unavailable["fields"].([]fileVaultEditorField) {
		if field.Available || field.Reason == "" {
			t.Fatal("unsupported field was omitted or lacked a refusal reason")
		}
	}
}
