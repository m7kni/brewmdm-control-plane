package profiles

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func TestSystemExtensionsEditorValueAuthority(t *testing.T) {
	for _, test := range []struct {
		name, raw string
		valid     bool
	}{
		{"boolean", `{"AllowUserOverrides":false}`, true},
		{"wrong boolean", `{"AllowUserOverrides":"false"}`, false},
		{"unknown", `{"Unexpected":true}`, false},
		{"wrong array", `{"AllowedTeamIdentifiers":"TEAMFIXTURE"}`, false},
		{"wrong item", `{"AllowedTeamIdentifiers":[true]}`, false},
		{"null", `{"AllowedSystemExtensions":null}`, false},
		{"dictionary", `{"AllowedSystemExtensions":{"TEAMFIXTURE":["app.example.extension"]}}`, true},
		{"type enum", `{"AllowedSystemExtensionTypes":{"TEAMFIXTURE":["NetworkExtension"]}}`, true},
		{"wrong type enum", `{"AllowedSystemExtensionTypes":{"TEAMFIXTURE":["UnexpectedExtension"]}}`, false},
		{"team collision", `{"AllowedTeamIdentifiers":["TEAMFIXTURE"],"AllowedSystemExtensions":{"TEAMFIXTURE":["app.example.extension"]}}`, false},
		{"removal collision", `{"RemovableSystemExtensions":{"TEAMFIXTURE":["app.example.extension"]},"NonRemovableSystemExtensions":{"TEAMFIXTURE":["app.example.extension"]}}`, false},
		{"UI removal collision", `{"RemovableSystemExtensions":{"TEAMFIXTURE":["app.example.extension"]},"NonRemovableFromUISystemExtensions":{"TEAMFIXTURE":["app.example.extension"]}}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := validateSystemExtensionsPayload([]byte(test.raw))
			if test.valid && err != nil {
				t.Fatal(err)
			}
			if !test.valid && !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("server accepted invalid payload: %v", err)
			}
		})
	}
}

func TestSystemExtensionsDescriptorMatchesGeneratedFixture(t *testing.T) {
	fixture, err := os.ReadFile("../../../web/e2e/fixtures/sysext-editor-descriptor.json")
	if err != nil {
		t.Fatal(err)
	}
	generated, err := json.Marshal(schema.GeneratedSystemExtensionsEditorDescriptor)
	if err != nil {
		t.Fatal(err)
	}
	var actual, expected any
	if err := json.Unmarshal(generated, &actual); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(fixture, &expected); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(actual, expected) {
		t.Fatal("pinned generated descriptor disagrees with generated browser fixture")
	}
}

func TestSystemExtensionsDescriptorAvailabilityAndIsolation(t *testing.T) {
	target := schema.Target{OS: "macOS", OSVersion: "14.0", Channel: "device", Enrollment: "device", Scope: "system"}
	response := systemExtensionsEditorSchema(target)
	find := func(response SystemExtensionsEditorSchemaResponse, path string) SystemExtensionsEditorSchemaField {
		t.Helper()
		for _, field := range response.Fields {
			if field.Path == path {
				return field
			}
		}
		t.Fatalf("missing pinned field %s", path)
		return SystemExtensionsEditorSchemaField{}
	}
	if field := find(response, "AllowedSystemExtensions.ANY.AllowedSystemExtensionsItems"); !field.Available {
		t.Fatalf("supported dictionary item unavailable: %s", field.Reason)
	}
	if field := find(response, "NonRemovableSystemExtensions"); field.Available || field.Reason == "" {
		t.Fatal("macOS 15+ field exposed as available on macOS 14")
	}
	target.OSVersion = "15.0"
	if field := find(systemExtensionsEditorSchema(target), "NonRemovableSystemExtensions"); !field.Available {
		t.Fatalf("macOS 15+ field unavailable: %s", field.Reason)
	}
	target.Channel = "user"
	if field := find(systemExtensionsEditorSchema(target), "AllowUserOverrides"); field.Available || field.Reason == "" {
		t.Fatal("device-channel-only field exposed on user channel")
	}
	t.Run("all mutable support fields", func(t *testing.T) {
		original := schema.GeneratedSystemExtensionsEditorDescriptor
		defer func() { schema.GeneratedSystemExtensionsEditorDescriptor = original }()
		field := original.Fields[0]
		field.Support = isolationSupportFixture()
		schema.GeneratedSystemExtensionsEditorDescriptor.Fields = []schema.SystemExtensionsEditorDescriptorField{field}
		assertSupportIsolation(t, field.Support, func() []schema.Support {
			return systemExtensionsEditorSchema(target).Fields[0].Support
		})
	})
	before, err := json.Marshal(schema.GeneratedSystemExtensionsEditorDescriptor)
	if err != nil {
		t.Fatal(err)
	}
	for index := range response.Fields {
		field := &response.Fields[index]
		field.Help = "mutated response"
		for supportIndex := range field.Support {
			rule := &field.Support[supportIndex]
			if rule.DeviceChannel != nil {
				*rule.DeviceChannel = !*rule.DeviceChannel
			}
			if rule.UserChannel != nil {
				*rule.UserChannel = !*rule.UserChannel
			}
		}
	}
	after, err := json.Marshal(schema.GeneratedSystemExtensionsEditorDescriptor)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("response mutation altered pinned process-wide descriptor")
	}
}

// Populate metadata that is currently absent from the pinned macOS fields too:
// new Apple metadata must not silently reintroduce response aliasing.
func isolationSupportFixture() []schema.Support {
	boolean := func(value bool) *bool { return &value }
	return []schema.Support{
		{OS: "macOS", DeviceChannel: boolean(true), UserChannel: boolean(false),
			Supervised: boolean(false), RequiresADE: boolean(false),
			SharedIPadDeviceChannel: boolean(false), SharedIPadUserChannel: boolean(false),
			AllowedEnrollments: []string{"device"}, AllowedScopes: []string{"system"},
			SharedIPadAllowedScopes: []string{"system"}},
		{OS: "macOS", AllowedEnrollments: []string{}, AllowedScopes: []string{}, SharedIPadAllowedScopes: []string{}},
		{OS: "macOS"},
	}
}

func assertSupportIsolation(t *testing.T, source []schema.Support, build func() []schema.Support) {
	t.Helper()
	before := isolationSupportFixture()
	response := build()
	if !reflect.DeepEqual(response, before) {
		t.Error("descriptor copy lost explicit false or nil versus empty scope metadata")
	}
	// Introspect Support so every mutable field is exercised, including future
	// pointer or slice additions, rather than just the currently populated ones.
	for index := range response {
		rule := reflect.ValueOf(&response[index]).Elem()
		for fieldIndex := 0; fieldIndex < rule.NumField(); fieldIndex++ {
			field := rule.Field(fieldIndex)
			switch field.Kind() {
			case reflect.Pointer:
				if !field.IsNil() {
					field.Elem().SetBool(!field.Elem().Bool())
				}
			case reflect.Slice:
				if field.Len() > 0 {
					field.Index(0).SetString("mutated response")
				}
			}
		}
	}
	if !reflect.DeepEqual(source, before) {
		t.Error("returned Support mutation altered generated metadata")
	}
	if !reflect.DeepEqual(build(), before) {
		t.Error("returned Support mutation altered later descriptor response")
	}
}
