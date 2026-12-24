package profiles

import (
	"errors"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/custompref"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

// thirdPartyProfile wraps one payload whose PayloadType is the given domain.
func thirdPartyProfile(t *testing.T, payloadType string, fields map[string]any) []byte {
	t.Helper()
	payload := map[string]any{"PayloadType": payloadType, "PayloadVersion": 1, "PayloadIdentifier": "com.example.third.payload", "PayloadUUID": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}
	for key, value := range fields {
		payload[key] = value
	}
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.third", "PayloadUUID": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		"PayloadDisplayName": "Third party", "PayloadContent": []any{payload},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestValidatorAcceptsBoundedThirdPartyPreferenceDomain(t *testing.T) {
	validator := fixtureValidator(t)
	fields := map[string]any{
		"FeatureEnabled": true, "ServerURL": "https://example.invalid", "RefreshDays": 7,
		"Policies": map[string]any{"Allowed": []any{"a", "b"}, "Nested": map[string]any{"Level": 2, "Ratio": 0.5}},
	}
	profile, err := validator.Validate(thirdPartyProfile(t, "com.example.vendor1", fields), fixtureTarget())
	if err != nil || len(profile.PayloadTypes) != 1 || profile.PayloadTypes[0] != "com.example.vendor1" {
		t.Fatalf("profile=%#v err=%v", profile, err)
	}
}

func TestValidatorAcceptsThirdPartyDomainBesideGeneratedPayload(t *testing.T) {
	validator := fixtureValidator(t)
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.mixed", "PayloadUUID": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		"PayloadContent": []any{
			map[string]any{"PayloadType": "com.apple.MCX", "PayloadVersion": 1, "PayloadIdentifier": "com.example.mixed.mcx", "PayloadUUID": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "dontAllowFDEDisable": false},
			map[string]any{"PayloadType": "com.example.vendor2", "PayloadVersion": 1, "PayloadIdentifier": "com.example.mixed.vendor", "PayloadUUID": "cccccccc-cccc-4ccc-8ccc-cccccccccccc", "Mode": "strict"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validator.Validate(raw, fixtureTarget()); err != nil {
		t.Fatalf("err=%v", err)
	}
}

func TestValidatorRefusesInvalidThirdPartyPreferenceDomain(t *testing.T) {
	validator := fixtureValidator(t)
	custom, err := custompref.New()
	if err != nil {
		t.Fatal(err)
	}
	limits := custom.Limits()
	deep := map[string]any{"Leaf": true}
	for range limits.NestingDepth + 4 {
		deep = map[string]any{"Down": deep}
	}
	manyItems := make([]any, limits.ArrayItems+1)
	for index := range manyItems {
		manyItems[index] = index
	}
	iosTarget := schema.Target{OS: "iOS", OSVersion: "18.0", Channel: "device", Enrollment: "device", Scope: "system", Platform: "ios", ModelFamily: "iPhone"}
	for _, tc := range []struct {
		name, domain string
		fields       map[string]any
		target       schema.Target
	}{
		{"single label", "vendor1", map[string]any{"Key": true}, fixtureTarget()},
		{"leading dot", ".com.example.vendor", map[string]any{"Key": true}, fixtureTarget()},
		{"empty label", "com..vendor", map[string]any{"Key": true}, fixtureTarget()},
		{"underscore", "com.example.vendor_one", map[string]any{"Key": true}, fixtureTarget()},
		{"label hyphen edge", "com.example.-vendor", map[string]any{"Key": true}, fixtureTarget()},
		{"space", "com.example.vendor one", map[string]any{"Key": true}, fixtureTarget()},
		{"unknown Apple domain", "com.apple.notAGeneratedType", map[string]any{"Key": true}, fixtureTarget()},
		{"bare Apple namespace", "com.apple", map[string]any{"Key": true}, fixtureTarget()},
		{"Apple case variant", "COM.APPLE.notAGeneratedType", map[string]any{"Key": true}, fixtureTarget()},
		{"product namespace", "com.brewmdm.agent", map[string]any{"Key": true}, fixtureTarget()},
		{"no preferences", "com.example.vendor1", nil, fixtureTarget()},
		{"too deep", "com.example.vendor1", deep, fixtureTarget()},
		{"too many array items", "com.example.vendor1", map[string]any{"Items": manyItems}, fixtureTarget()},
		{"oversize string", "com.example.vendor1", map[string]any{"Key": strings.Repeat("x", limits.StringBytes+1)}, fixtureTarget()},
		{"oversize key", "com.example.vendor1", map[string]any{strings.Repeat("k", limits.KeyBytes+1): true}, fixtureTarget()},
		{"oversize data value", "com.example.vendor1", map[string]any{"Blob": make([]byte, limits.PayloadBytes+1)}, fixtureTarget()},
		{"iOS has no custom preference payloads", "com.example.vendor1", map[string]any{"Key": true}, iosTarget},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := validator.Validate(thirdPartyProfile(t, tc.domain, tc.fields), tc.target)
			if !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestValidatorKeepsRefusingUnknownKeysInGeneratedPayloads(t *testing.T) {
	validator := fixtureValidator(t)
	_, err := validator.Validate(thirdPartyProfile(t, "com.apple.MCX", map[string]any{"NotAnAppleKey": true}), fixtureTarget())
	if !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("err=%v", err)
	}
}

// A third-party payload is applied through the managed-preferences mechanism,
// so it takes the generated User Enrollment verdict of that row.
func TestValidatorRefusesThirdPartyPreferenceDomainUnderUserEnrollment(t *testing.T) {
	validator := fixtureValidator(t)
	raw := thirdPartyProfile(t, "com.example.vendor1", map[string]any{"boolKey1": true})
	macUE := schema.Target{OS: "macOS", OSVersion: "26.0", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "user", Scope: "system", SupervisionKnown: true}
	if _, err := validator.Validate(raw, macUE); !errors.Is(err, ErrInvalidProfile) || !errors.Is(err, schema.ErrUserEnrollmentForbidden) {
		t.Fatalf("User Enrollment err=%v, want invalid profile carrying Apple's reason", err)
	}
	same := macUE
	same.Enrollment = "device"
	if _, err := validator.Validate(raw, same); err != nil {
		t.Fatalf("device enrolment err=%v", err)
	}
}

func TestValidatorRefusesNonStringEnvelopeKeysInThirdPartyPayload(t *testing.T) {
	validator := fixtureValidator(t)
	for name, fields := range map[string]map[string]any{
		"nested dict display name": {"PayloadDisplayName": map[string]any{"a": "b"}, "boolKey1": true},
		"array description":        {"PayloadDescription": []any{"a"}, "boolKey1": true},
		"integer organization":     {"PayloadOrganization": 3, "boolKey1": true},
		"string removal flag":      {"PayloadRemovalDisallowed": "yes", "boolKey1": true},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := validator.Validate(thirdPartyProfile(t, "com.example.vendor1", fields), fixtureTarget()); !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	ok := map[string]any{"PayloadDisplayName": "Name", "PayloadDescription": "d", "PayloadOrganization": "o", "boolKey1": true}
	if _, err := validator.Validate(thirdPartyProfile(t, "com.example.vendor1", ok), fixtureTarget()); err != nil {
		t.Fatalf("string envelope keys refused: %v", err)
	}
}
