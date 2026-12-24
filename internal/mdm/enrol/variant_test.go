package enrol

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

var modeMatrix = []Variant{
	VariantOTAMacOS,
	VariantOTAIOS,
	{Mode: modeWatch, Platform: "watchOS"},
	{Mode: ModeADE, Platform: PlatformMacOS},
	{Mode: ModeADE, Platform: PlatformIOS},
	{Mode: ModeADDE, Platform: PlatformMacOS},
	{Mode: ModeADDE, Platform: PlatformIOS},
	{Mode: ModeBYOD, Platform: PlatformMacOS},
	{Mode: ModeBYOD, Platform: PlatformIOS},
	{Mode: ModeOTA, Platform: PlatformTVOS},
	{Mode: ModeADE, Platform: PlatformTVOS},
	{Mode: ModeOTA, Platform: PlatformVisionOS},
	{Mode: ModeADE, Platform: PlatformVisionOS},
	{Mode: ModeADDE, Platform: PlatformVisionOS},
	{Mode: ModeBYOD, Platform: PlatformVisionOS},
}

func variantConfig(t *testing.T, variant Variant) Config {
	t.Helper()
	config := fixtureConfig(t)
	config.Variant = variant
	if variant.Mode == ModeBYOD {
		config.Issuance.accessRights = 0
		config.Issuance.fixedUserEnrollment = true
	}
	if variant.accountDriven() {
		config.AssignedManagedAppleID = "employee@managed.example.test"
		if variant.Platform == PlatformIOS {
			config.RequiredAppIDForMDM = 1234567890
		}
	}
	return config
}

func generatedMDMPayload(t *testing.T, variant Variant) map[string]any {
	t.Helper()
	profile, err := Generate(context.Background(), variantConfig(t, variant), &recordingSigner{})
	if err != nil {
		t.Fatalf("Generate(%s) error = %v", variant, err)
	}
	return payload(t, dictionary(t, parsePlist(t, profile.Payload))["PayloadContent"].([]any), "com.apple.mdm")
}

func TestModeMatrixGeneratesEveryVariantValidAgainstGeneratedKeyTable(t *testing.T) {
	t.Parallel()
	for _, variant := range modeMatrix {
		t.Run(variant.String(), func(t *testing.T) {
			t.Parallel()
			mdm := generatedMDMPayload(t, variant)
			rights, hasRights := mdm["AccessRights"]
			if variant.Mode == ModeBYOD {
				if hasRights {
					t.Errorf("BYOD AccessRights = %v, must be absent or the client cancels enrolment", rights)
				}
			} else if rights != AccessRights {
				t.Errorf("AccessRights = %v, want %d", rights, AccessRights)
			}
			mode, hasMode := mdm["EnrollmentMode"]
			switch variant.Mode {
			case ModeADDE:
				if mode != "ADDE" {
					t.Errorf("EnrollmentMode = %v, want ADDE", mode)
				}
			case ModeBYOD:
				if mode != "BYOD" {
					t.Errorf("EnrollmentMode = %v, want BYOD", mode)
				}
			default:
				if hasMode {
					t.Errorf("EnrollmentMode = %v, want absent", mode)
				}
			}
			if _, has := mdm["AssignedManagedAppleID"]; has != variant.accountDriven() {
				t.Errorf("AssignedManagedAppleID present = %t, want %t", has, variant.accountDriven())
			}
			if _, has := mdm["RequiredAppIDForMDM"]; has != (variant.accountDriven() && variant.Platform == PlatformIOS) {
				t.Errorf("RequiredAppIDForMDM present = %t", has)
			}
			capabilities, _ := mdm["ServerCapabilities"].([]any)
			perUser := contains(capabilities, capabilityPerUserConnections)
			if wantPerUser := variant.Platform == PlatformMacOS || variant.Mode == ModeADE && variant.Platform == PlatformIOS; perUser != wantPerUser {
				t.Errorf("per-user-connections present = %t, want %t (%v)", perUser, wantPerUser, capabilities)
			}
			// macOS user enrollment forbids SetBootstrapToken
			// (mdm/checkin/setbootstraptoken.yaml), so BYOD never offers escrow.
			bootstrap := contains(capabilities, capabilityBootstrapToken)
			if wantBootstrap := variant.Platform == PlatformMacOS && variant.Mode != ModeBYOD; bootstrap != wantBootstrap {
				t.Errorf("bootstraptoken present = %t, want %t (%v)", bootstrap, wantBootstrap, capabilities)
			}
			if want := variant.Platform == PlatformIOS && (variant.Mode == ModeOTA || variant.Mode == ModeADE); contains(capabilities, capabilityToken) != want {
				t.Errorf("ServerCapabilities = %v, want Watch pairing capability %t", capabilities, want)
			}
			if mdm["SignMessage"] != true || mdm["CheckOutWhenRemoved"] != true {
				t.Error("SignMessage and CheckOutWhenRemoved must stay true for every variant")
			}
			config := variantConfig(t, variant)
			topic, err := config.validate()
			if err != nil {
				t.Fatal(err)
			}
			if err := validateMDMPayload(variant, mdmPayloadEntries(config, topic)); err != nil {
				t.Errorf("validateMDMPayload() = %v", err)
			}
		})
	}
}

// Keep Apple's supervision and account-driven key limits covered.
func TestAppleWatchAndAppleTVFollowTheGeneratedKeyTable(t *testing.T) {
	t.Parallel()
	watch := schema.Target{OS: "watchOS", OSVersion: ValidationOSVersion, Platform: "watchos", ModelFamily: "Apple Watch", Channel: "device", Enrollment: "device", Scope: "system", SupervisionKnown: true}
	if err := schema.Validate(schema.FamilyProfile, "com.apple.mdm", watch); !errors.Is(err, schema.ErrSupervisionRequired) {
		t.Fatalf("unsupervised watch = %v, want a supervision refusal", err)
	}
	watch.Enrollment, watch.Supervised = "supervised", true
	targets := append((Variant{Mode: ModeOTA, Platform: PlatformTVOS}).validationTargets(), watch)
	for _, target := range targets {
		for _, key := range []string{"EnrollmentMode", "AssignedManagedAppleID"} {
			if err := schema.ValidateRawProfileKeys("com.apple.mdm", [][]string{{key}}, target); err == nil {
				t.Errorf("%s accepts %s", target.OS, key)
			}
		}
	}
}

func TestModeMatrixRefusesKeyAndValuePerVariant(t *testing.T) {
	t.Parallel()
	byod := Variant{Mode: ModeBYOD, Platform: PlatformIOS}
	adde := Variant{Mode: ModeADDE, Platform: PlatformIOS}
	ade := Variant{Mode: ModeADE, Platform: PlatformIOS}
	set := func(key string, value plistValue) func([]plistEntry) []plistEntry {
		return func(entries []plistEntry) []plistEntry {
			for index := range entries {
				if entries[index].key == key {
					entries[index].value = value
					return entries
				}
			}
			return append(entries, entry(key, value))
		}
	}
	remove := func(key string) func([]plistEntry) []plistEntry {
		return func(entries []plistEntry) []plistEntry {
			return slices.DeleteFunc(entries, func(field plistEntry) bool { return field.key == key })
		}
	}
	for _, scenario := range []struct {
		name    string
		variant Variant
		mutate  func([]plistEntry) []plistEntry
		want    string
	}{
		// Key refusals come from the generated com.apple.mdm table.
		{"ota-macOS key unavailable on macOS", VariantOTAMacOS, set("RequiredAppIDForMDM", integerValue(1)), "key RequiredAppIDForMDM: com.apple.mdm is unavailable on macOS"},
		{"ota-iOS key unavailable on iOS", VariantOTAIOS, set("PromptUserToAllowBootstrapTokenForAuthentication", booleanValue(true)), "key PromptUserToAllowBootstrapTokenForAuthentication: com.apple.mdm is unavailable on iOS"},
		{"ade key removed before iOS 27.0", ade, set("ManagedAppleID", stringValue("user@example.test")), "key ManagedAppleID: com.apple.mdm is removed on iOS 27.0"},
		{"adde unknown key", adde, set("EnrolmentMode", stringValue("ADDE")), `raw profile key "EnrolmentMode" is unknown`},
		{"byod unknown key", byod, set("UserEnrollment", booleanValue(true)), `raw profile key "UserEnrollment" is unknown`},
		// Value refusals come from the mode matrix and Apple's rangelists.
		{"ota-macOS access right 2 without 1", VariantOTAMacOS, set("AccessRights", integerValue(2)), "sets 2 without 1"},
		{"ota-iOS enrollment mode on a profile download", VariantOTAIOS, set("EnrollmentMode", stringValue("ADDE")), "EnrollmentMode is only for account-driven enrolment"},
		{"ade token capability", ade, set("ServerCapabilities", arrayValue(stringValue(capabilityPerUserConnections), stringValue("com.apple.mdm.unknown"))), "outside Apple's rangelist"},
		{"ade without per-user connections", ade, remove("ServerCapabilities"), "ServerCapabilities [], want [com.apple.mdm.per-user-connections com.apple.mdm.token]"},
		{"adde wrong enrollment mode", adde, set("EnrollmentMode", stringValue("BYOD")), "EnrollmentMode must be ADDE"},
		{"adde missing assigned account", adde, remove("AssignedManagedAppleID"), "AssignedManagedAppleID is required"},
		{"byod access rights", byod, set("AccessRights", integerValue(AccessRights)), "AccessRights must be absent"},
		{"byod missing enrollment mode", byod, remove("EnrollmentMode"), "EnrollmentMode must be BYOD"},
		{"macOS byod per-user connections removed", Variant{Mode: ModeBYOD, Platform: PlatformMacOS}, remove("ServerCapabilities"), "want [com.apple.mdm.per-user-connections]"},
		{"macOS byod bootstrap token escrow", Variant{Mode: ModeBYOD, Platform: PlatformMacOS}, set("ServerCapabilities", arrayValue(stringValue(capabilityBootstrapToken), stringValue(capabilityPerUserConnections))), "want [com.apple.mdm.per-user-connections]"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()
			config := variantConfig(t, scenario.variant)
			topic, err := config.validate()
			if err != nil {
				t.Fatal(err)
			}
			entries := mdmPayloadEntries(config, topic)
			if err := validateMDMPayload(scenario.variant, entries); err != nil {
				t.Fatalf("unmodified %s payload refused: %v", scenario.variant, err)
			}
			err = validateMDMPayload(scenario.variant, scenario.mutate(entries))
			if !errors.Is(err, errInvalidConfig) || !strings.Contains(err.Error(), scenario.want) {
				t.Fatalf("validateMDMPayload() = %v, want refusal containing %q", err, scenario.want)
			}
		})
	}
}

func TestGenerateRefusesConfigurationOutsideItsVariant(t *testing.T) {
	t.Parallel()
	for _, scenario := range []struct {
		name   string
		mutate func(*Config)
	}{
		{"no variant", func(config *Config) { config.Variant = Variant{} }},
		{"unknown platform", func(config *Config) { config.Variant = Variant{Mode: ModeOTA, Platform: "audioOS"} }},
		{"account-driven user enrolment on Apple TV", func(config *Config) {
			config.Variant, config.AssignedManagedAppleID = Variant{Mode: ModeBYOD, Platform: PlatformTVOS}, "employee@managed.example.test"
		}},
		{"downloadable enrolment on Apple Watch", func(config *Config) { config.Variant = Variant{Mode: ModeOTA, Platform: "watchOS"} }},
		{"account-driven device enrolment on Apple Watch", func(config *Config) {
			config.Variant, config.AssignedManagedAppleID = Variant{Mode: ModeADDE, Platform: "watchOS"}, "employee@managed.example.test"
		}},
		{"automated enrolment on Apple Watch", func(config *Config) { config.Variant = Variant{Mode: ModeADE, Platform: "watchOS"} }},
		{"unknown mode", func(config *Config) { config.Variant = Variant{Mode: "shared-ipad", Platform: PlatformIOS} }},
		{"assigned account on a profile download", func(config *Config) { config.AssignedManagedAppleID = "employee@managed.example.test" }},
		{"required app on a profile download", func(config *Config) {
			config.Variant, config.RequiredAppIDForMDM = VariantOTAIOS, 1234567890
		}},
		{"required app on macOS account-driven", func(config *Config) {
			config.Variant, config.AssignedManagedAppleID, config.RequiredAppIDForMDM = Variant{Mode: ModeADDE, Platform: PlatformMacOS}, "employee@managed.example.test", 1234567890
		}},
		{"account-driven without assigned account", func(config *Config) {
			config.Variant = Variant{Mode: ModeBYOD, Platform: PlatformIOS}
			config.Issuance.accessRights = 0
			config.Issuance.fixedUserEnrollment = true
		}},
		{"BYOD with device rights reservation", func(config *Config) {
			config.Variant, config.AssignedManagedAppleID = Variant{Mode: ModeBYOD, Platform: PlatformIOS}, "employee@managed.example.test"
		}},
		{"device enrolment with fixed user rights", func(config *Config) {
			config.Issuance.accessRights = 0
			config.Issuance.fixedUserEnrollment = true
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()
			config := fixtureConfig(t)
			scenario.mutate(&config)
			signer := &recordingSigner{}
			if _, err := Generate(context.Background(), config, signer); !errors.Is(err, errInvalidConfig) {
				t.Fatalf("Generate() error = %v, want invalid configuration", err)
			}
			if signer.received != nil {
				t.Fatal("an invalid profile reached the signer")
			}
		})
	}
}

func TestOTAVariantNamesOnlyDownloadablePlatforms(t *testing.T) {
	t.Parallel()
	for _, platform := range []Platform{PlatformMacOS, PlatformIOS, PlatformTVOS, PlatformVisionOS} {
		variant, err := OTAVariant(platform)
		if err != nil || variant != (Variant{Mode: ModeOTA, Platform: platform}) {
			t.Errorf("OTAVariant(%s) = %v, %v", platform, variant, err)
		}
	}
	for _, platform := range []Platform{"", "macos", "ios", "iPadOS", "tvos", "audioOS", "watchOS"} {
		if _, err := OTAVariant(platform); err == nil {
			t.Errorf("OTAVariant(%q) succeeded", platform)
		}
	}
}
