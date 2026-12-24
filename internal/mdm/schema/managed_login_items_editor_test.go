package schema_test

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

// This fixture follows Rules -> Rule -> RuleType/RuleValue in the pinned Apple
// com.apple.servicemanagement metadata. Rule is an array-item schema marker,
// not a wire dictionary key. Exercise the real authoring validator.
func TestManagedLoginItemsAuthoringBoundary(t *testing.T) {
	target := schema.Target{OS: "macOS", OSVersion: "27.0", Channel: "device", Enrollment: "device", Scope: "system"}
	for _, path := range []string{"Rules", "Rules.Rule.RuleType", "Rules.Rule.RuleValue"} {
		if err := schema.ValidateKey(schema.FamilyProfile, "com.apple.servicemanagement", path, target); err != nil {
			t.Fatalf("pinned metadata rejected %s: %v", path, err)
		}
		t.Logf("pinned metadata accepts %s for %+v", path, target)
	}
	if err := schema.ValidateRawProfileKeys("com.apple.servicemanagement", [][]string{{"Rules"}, {"Rules", "RuleType"}, {"Rules", "RuleValue"}}, target); err != nil {
		t.Fatalf("valid wire path rejected: %v", err)
	}
	payload := map[string]any{
		"PayloadType": "com.apple.servicemanagement", "PayloadVersion": 1,
		"PayloadIdentifier": "com.example.login-items.payload", "PayloadUUID": "11111111-1111-4111-8111-111111111111",
		"Rules": []any{map[string]any{"RuleType": "BundleIdentifier", "RuleValue": "com.example.myapp"}},
	}
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadScope": "System",
		"PayloadIdentifier": "com.example.login-items", "PayloadUUID": "22222222-2222-4222-8222-222222222222",
		"PayloadDisplayName": "Managed login items", "PayloadContent": []any{payload},
	})
	if err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validator.Inspect(raw); err != nil {
		t.Fatalf("valid XML envelope refused: %v", err)
	}
	t.Log("real profile validator accepts XML envelope")
	if _, err := validator.Validate(raw, target); err != nil {
		t.Fatalf("schema-valid managed login items cannot pass existing profile authoring validation: %v", err)
	}
}
