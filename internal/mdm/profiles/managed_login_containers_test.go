package profiles

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

func managedLoginContainerProfile(t *testing.T, fields map[string]any) []byte {
	t.Helper()
	payload := map[string]any{
		"PayloadType": schema.GeneratedManagedLoginItemsEditorPayloadType, "PayloadVersion": 1,
		"PayloadIdentifier": "com.example.login.payload", "PayloadUUID": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
	}
	for key, value := range fields {
		payload[key] = value
	}
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1,
		"PayloadIdentifier": "com.example.login", "PayloadUUID": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		"PayloadContent": []any{payload},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestValidatorManagedLoginContainerShape(t *testing.T) {
	validator := fixtureValidator(t)
	rule := map[string]any{"RuleType": "BundleIdentifier", "RuleValue": "com.example.app"}
	for _, fixture := range []struct {
		name  string
		rules any
		valid bool
	}{
		{"canonical array of dictionaries", []any{rule}, true},
		{"multiple dictionary items", []any{rule, map[string]any{"RuleType": "Label", "RuleValue": "com.example.helper", "Comment": "Managed helper"}}, true},
		// Only containers are checked here: do not introduce required-field or
		// scalar-value validation into the existing raw-upload contract.
		{"empty array", []any{}, true},
		{"empty dictionary item", []any{map[string]any{}}, true},
		{"Rules dictionary", rule, false},
		{"Rules empty dictionary", map[string]any{}, false},
		{"Rules string", "not an array", false},
		{"Rules integer", 1, false},
		{"Rules boolean", true, false},
		{"nested array", []any{[]any{rule}}, false},
		{"nested empty array", []any{[]any{}}, false},
		{"string item", []any{"not a dictionary"}, false},
		{"integer item", []any{1}, false},
		{"boolean item", []any{true}, false},
		{"mixed valid and scalar items", []any{rule, "not a dictionary"}, false},
		{"mixed valid and nested items", []any{rule, []any{rule}}, false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			raw := managedLoginContainerProfile(t, map[string]any{"Rules": fixture.rules})
			// This must be syntactically valid XML with a valid envelope. A
			// refusal by the plist parser would not exercise the regression.
			if _, err := validator.Inspect(raw); err != nil {
				t.Fatalf("fixture failed envelope inspection: %v", err)
			}
			profile, err := validator.Validate(raw, fixtureTarget())
			if !fixture.valid {
				if !errors.Is(err, ErrInvalidProfile) {
					t.Fatalf("schema-wrong container accepted by public Validator.Validate: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("valid managed-login container refused: %v", err)
			}
			if !bytes.Equal(profile.Raw, raw) || profile.RawSHA256 != sha256.Sum256(raw) || len(profile.PayloadTypes) != 1 || profile.PayloadTypes[0] != schema.GeneratedManagedLoginItemsEditorPayloadType {
				t.Fatal("validated profile lost byte-exact payload custody")
			}
		})
	}
	if _, err := validator.Validate(managedLoginContainerProfile(t, nil), fixtureTarget()); err != nil {
		t.Fatalf("container guard introduced a required-field contract: %v", err)
	}
}

func TestValidatorManagedLoginContainerGuardPreservesRefusals(t *testing.T) {
	validator := fixtureValidator(t)
	rule := map[string]any{"RuleType": "BundleIdentifier", "RuleValue": "com.example.app"}
	for _, fixture := range []struct {
		name   string
		fields map[string]any
	}{
		{"unknown root", map[string]any{"Rules": []any{rule}, "Unexpected": true}},
		{"unknown item", map[string]any{"Rules": []any{map[string]any{"RuleType": "BundleIdentifier", "RuleValue": "com.example.app", "Unexpected": true}}}},
		{"literal Rule", map[string]any{"Rules": []any{map[string]any{"Rule": rule}}}},
		{"literal ANY", map[string]any{"Rules": []any{map[string]any{"ANY": rule}}}},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			if _, err := validator.Validate(managedLoginContainerProfile(t, fixture.fields), fixtureTarget()); !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("unknown key accepted: %v", err)
			}
		})
	}
	raw := managedLoginContainerProfile(t, map[string]any{"Rules": []any{rule}})
	for _, target := range []schema.Target{
		{OS: "macOS", OSVersion: "12.0", Channel: "device", Enrollment: "device", Scope: "system"},
		{OS: "iOS", OSVersion: "27.0", Channel: "device", Enrollment: "device", Scope: "system"},
		{OS: "macOS", OSVersion: "27.0", Channel: "user", Enrollment: "device", Scope: "system"},
		{OS: "macOS", OSVersion: "27.0", Channel: "device", Enrollment: "user", Scope: "system"},
		{OS: "macOS", OSVersion: "27.0", Channel: "other", Enrollment: "device", Scope: "system"},
	} {
		if _, err := validator.Validate(raw, target); !errors.Is(err, ErrInvalidProfile) {
			t.Fatalf("invalid target accepted: %+v: %v", target, err)
		}
	}
	if _, err := validator.Validate(signedFixture(t, raw, false), fixtureTarget()); !errors.Is(err, ErrSignedProfile) {
		t.Fatalf("managed-login CMS accepted: %v", err)
	}
}
