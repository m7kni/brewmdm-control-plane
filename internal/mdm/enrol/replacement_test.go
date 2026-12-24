package enrol

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func generatedPayload(t *testing.T, config Config) []byte {
	t.Helper()
	profile, err := Generate(context.Background(), config, &recordingSigner{})
	if err != nil {
		t.Fatalf("Generate(%s) error = %v", config.Variant, err)
	}
	return profile.Payload
}

func TestCheckReplacementAcceptsAFreshIssuanceOfTheSameVariant(t *testing.T) {
	t.Parallel()
	for _, variant := range modeMatrix {
		t.Run(variant.String(), func(t *testing.T) {
			t.Parallel()
			installed := variantConfig(t, variant)
			replacement := installed
			// A replacement keeps the identifier; challenge and UUIDs are new.
			replacement.Issuance.challenge = "a-later-challenge"
			replacement.ProfileUUID, replacement.MDMUUID, replacement.SCEPUUID = "0E1D1C0B-1111-4A5A-9D19-80297A0E87BB", "0E1D1C0B-2222-44C9-A104-FA0DCE94CFA8", "0E1D1C0B-3333-40A4-AC4D-3456592F165C"
			if err := CheckReplacement(generatedPayload(t, installed), generatedPayload(t, replacement)); err != nil {
				t.Fatalf("CheckReplacement() = %v", err)
			}
		})
	}
}

func TestCheckReplacementRefusesChangesAppleRejects(t *testing.T) {
	t.Parallel()
	byod := Variant{Mode: ModeBYOD, Platform: PlatformIOS}
	adde := Variant{Mode: ModeADDE, Platform: PlatformIOS}
	narrow := func(config *Config) { config.Issuance.accessRights = 1 | 2 | 16 }
	for _, scenario := range []struct {
		name               string
		installed, replace Variant
		mutateInstalled    func(*Config)
		mutateReplacement  func(*Config)
		want               string
	}{
		{"added access right", VariantOTAMacOS, VariantOTAMacOS, narrow, func(config *Config) { config.Issuance.accessRights = 1 | 2 | 16 | 8 }, "AccessRights adds bits 8"},
		{"enrollment mode change", adde, byod, nil, nil, "EnrollmentMode must not change"},
		{"enrollment mode added", VariantOTAIOS, adde, nil, nil, "EnrollmentMode must not change"},
		{"assigned account change", adde, adde, nil, func(config *Config) { config.AssignedManagedAppleID = "someone-else@managed.example.test" }, "AssignedManagedAppleID must not change"},
		{"per-user connections added", VariantOTAIOS, Variant{Mode: ModeADE, Platform: PlatformIOS}, nil, nil, "per-user-connections must not be added or removed"},
		{"per-user connections removed", Variant{Mode: ModeADE, Platform: PlatformIOS}, VariantOTAIOS, nil, nil, "per-user-connections must not be added or removed"},
		{"required app change", adde, adde, nil, func(config *Config) { config.RequiredAppIDForMDM = 999999 }, "RequiredAppIDForMDM must not change"},
		{"required app removed", adde, adde, nil, func(config *Config) { config.RequiredAppIDForMDM = 0 }, "RequiredAppIDForMDM must not change"},
		{"required app added", adde, adde, func(config *Config) { config.RequiredAppIDForMDM = 0 }, func(config *Config) { config.RequiredAppIDForMDM = 1234567890 }, "RequiredAppIDForMDM must not change"},
		{"server URL change", VariantOTAMacOS, VariantOTAMacOS, nil, func(config *Config) {
			config.CheckInURL = mustURL(t, "https://other.example.test/mdm/v1/checkin")
			config.ServerURL = mustURL(t, "https://other.example.test/mdm/v1/connect")
			config.SCEPURL = mustURL(t, "https://other.example.test/mdm/v1/scep")
		}, "ServerURL must not change"},
		{"topic change", VariantOTAMacOS, VariantOTAMacOS, nil, func(config *Config) {
			config.PushCertificate = fixturePushCertificate(t, "com.apple.mgmt.another-topic")
		}, "Topic must not change"},
		{"different identifier is not a replacement", VariantOTAMacOS, VariantOTAMacOS, nil, func(config *Config) { config.Identifier = "app.brewmdm.other" }, "PayloadIdentifier differs"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()
			installed, replacement := variantConfig(t, scenario.installed), variantConfig(t, scenario.replace)
			if scenario.mutateInstalled != nil {
				scenario.mutateInstalled(&installed)
				scenario.mutateInstalled(&replacement)
			}
			if scenario.mutateReplacement != nil {
				scenario.mutateReplacement(&replacement)
			}
			err := CheckReplacement(generatedPayload(t, installed), generatedPayload(t, replacement))
			if !errors.Is(err, ErrReplacementRefused) || !strings.Contains(err.Error(), scenario.want) {
				t.Fatalf("CheckReplacement() = %v, want refusal containing %q", err, scenario.want)
			}
		})
	}
}

func TestCheckReplacementAllowsRemovingAccessRights(t *testing.T) {
	t.Parallel()
	installed, replacement := fixtureConfig(t), fixtureConfig(t)
	replacement.Issuance.accessRights = 1 | 2 | 16
	if err := CheckReplacement(generatedPayload(t, installed), generatedPayload(t, replacement)); err != nil {
		t.Fatalf("narrowing AccessRights refused: %v", err)
	}
}

func TestCheckReplacementRefusesAccessRightsAddedToAnAbsentMask(t *testing.T) {
	t.Parallel()
	installed := generatedPayload(t, variantConfig(t, Variant{Mode: ModeBYOD, Platform: PlatformIOS}))
	// Hand-edit the BYOD payload to carry AccessRights with BYOD retained, a
	// replacement the generator itself would refuse to compose.
	replacement := strings.Replace(string(installed), "<key>EnrollmentMode</key>", "<key>AccessRights</key><integer>1</integer><key>EnrollmentMode</key>", 1)
	err := CheckReplacement(installed, []byte(replacement))
	if !errors.Is(err, ErrReplacementRefused) || !strings.Contains(err.Error(), "AccessRights adds bits 1") {
		t.Fatalf("CheckReplacement() = %v", err)
	}
}

func TestCheckReplacementRefusesMalformedProfiles(t *testing.T) {
	t.Parallel()
	valid := generatedPayload(t, fixtureConfig(t))
	for name, raw := range map[string]string{
		"not a plist":     "not a plist",
		"no mdm payload":  strings.Replace(string(valid), "<string>com.apple.mdm</string>", "<string>com.apple.other</string>", 1),
		"two mdm payload": strings.Replace(string(valid), "<string>com.apple.security.scep</string>", "<string>com.apple.mdm</string>", 1),
	} {
		if err := CheckReplacement(valid, []byte(raw)); !errors.Is(err, ErrReplacementRefused) {
			t.Errorf("%s: CheckReplacement() = %v", name, err)
		}
	}
}

// Generate keeps every endpoint on one host, so a CheckInURL-only change is a
// hand-edited replacement: every other immutable value stays equal.
func TestCheckReplacementRefusesACheckInURLOnlyChange(t *testing.T) {
	t.Parallel()
	installed := generatedPayload(t, fixtureConfig(t))
	replacement := strings.Replace(string(installed), "<string>https://mdm.example.test/mdm/v1/checkin</string>", "<string>https://mdm.example.test/mdm/v2/checkin</string>", 1)
	if replacement == string(installed) {
		t.Fatal("fixture CheckInURL not found")
	}
	err := CheckReplacement(installed, []byte(replacement))
	if !errors.Is(err, ErrReplacementRefused) || !strings.Contains(err.Error(), "CheckInURL must not change") {
		t.Fatalf("CheckReplacement() = %v", err)
	}
}
