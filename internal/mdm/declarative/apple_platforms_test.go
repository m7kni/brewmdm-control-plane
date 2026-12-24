package declarative

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// Constructed from the pinned Apple schema, not from device recordings.

func appleTarget(operatingSystem, platform, family, version, enrollment string) schema.Target {
	return schema.Target{OS: operatingSystem, OSVersion: version, Channel: "device", Enrollment: enrollment, Scope: "system", Platform: platform, ModelFamily: family, SupervisionKnown: true, Supervised: enrollment == "supervised"}
}

func tvTarget(version, enrollment string) schema.Target {
	return appleTarget("tvOS", "tvos", "Apple TV", version, enrollment)
}

func watchTarget(version, enrollment string) schema.Target {
	return appleTarget("watchOS", "watchos", "Apple Watch", version, enrollment)
}

func visionTarget(version, enrollment string) schema.Target {
	return appleTarget("visionOS", "visionos", "Apple Vision", version, enrollment)
}

// Each registry at the pinned Apple schema revision, written out once so a
// regeneration that changes it is reviewed.
var pinnedApplePlatformRegistries = map[string][]string{
	"tvOS": {
		"device.identifier.serial-number",
		"device.identifier.udid",
		"device.model.family",
		"device.model.identifier",
		"device.model.marketing-name",
		"device.model.number",
		"device.operating-system.build-version",
		"device.operating-system.family",
		"device.operating-system.marketing-name",
		"device.operating-system.supplemental.build-version",
		"device.operating-system.supplemental.extra-version",
		"device.operating-system.version",
		"enhanced-logging.noninteractive-eligibility",
		"enhanced-logging.status",
		"enhanced-logging.timestamp",
		"mdm.app",
		"mdm.enrollment-type",
		"mdm.is-awaiting-configuration",
		"security.certificate.list",
		"softwareupdate.device-id",
		"softwareupdate.failure-reason",
		"softwareupdate.install-reason",
		"softwareupdate.install-state",
		"softwareupdate.pending-version",
	},
	"watchOS": {
		"device.identifier.serial-number",
		"device.identifier.udid",
		"device.model.family",
		"device.model.identifier",
		"device.model.marketing-name",
		"device.model.number",
		"device.operating-system.build-version",
		"device.operating-system.family",
		"device.operating-system.marketing-name",
		"device.operating-system.supplemental.build-version",
		"device.operating-system.supplemental.extra-version",
		"device.operating-system.version",
		"mdm.app",
		"mdm.enrollment-type",
		"passcode.is-compliant",
		"passcode.is-present",
		"security.certificate.list",
		"security.lockdown-mode",
	},
	"visionOS": {
		"account.list.caldav",
		"account.list.carddav",
		"account.list.exchange",
		"account.list.google",
		"account.list.ldap",
		"account.list.mail.incoming",
		"account.list.mail.outgoing",
		"account.list.subscribed-calendar",
		"app.managed.list",
		"device.identifier.serial-number",
		"device.identifier.udid",
		"device.model.family",
		"device.model.identifier",
		"device.model.marketing-name",
		"device.model.number",
		"device.operating-system.build-version",
		"device.operating-system.family",
		"device.operating-system.marketing-name",
		"device.operating-system.supplemental.build-version",
		"device.operating-system.supplemental.extra-version",
		"device.operating-system.version",
		"mdm.app",
		"mdm.enrollment-type",
		"mdm.is-awaiting-configuration",
		"mdm.is-return-to-service",
		"passcode.is-compliant",
		"passcode.is-present",
		"security.certificate.list",
		"softwareupdate.device-id",
		"softwareupdate.failure-reason",
		"softwareupdate.install-reason",
		"softwareupdate.install-state",
		"softwareupdate.pending-version",
	},
}

func TestApplePlatformStatusRegistriesAreEveryStatusItemOfTheGeneratedSchema(t *testing.T) {
	t.Parallel()
	for operatingSystem, target := range map[string]schema.Target{"tvOS": tvTarget("27.2", "supervised"), "watchOS": watchTarget("27.2", "supervised"), "visionOS": visionTarget("27.2", "supervised")} {
		registry := StatusItemsForTarget(target)
		if !reflect.DeepEqual(registry, pinnedApplePlatformRegistries[operatingSystem]) {
			t.Errorf("%s registry = %v", operatingSystem, registry)
		}
		for _, name := range registry {
			if _, excluded := statusSubscriptionExclusions[name]; excluded {
				t.Errorf("%s subscribes to excluded item %s", operatingSystem, name)
			}
		}
		for _, name := range []string{"package.list", "diskmanagement.filevault.enabled", "services.background-task", "mdm.is-shared-ipad"} {
			if slices.Contains(registry, name) {
				t.Errorf("%s registry carries %s", operatingSystem, name)
			}
		}
	}
}

const applePlatformCapabilities = `{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["device.identifier.serial-number","device.identifier.udid","device.model.family","mdm.enrollment-type","package.list","passcode.is-present","security.lockdown-mode","softwareupdate.install-state"]}}`

// The subscription is the registry intersected with what the device advertises
// and with Apple's own limits for the release and the enrolment type: a watch
// is subscribed only while supervised, and a personally owned Apple Vision
// never reports its identifiers.
func TestApplePlatformSubscriptionsFollowReleaseAndEnrolmentType(t *testing.T) {
	t.Parallel()
	capabilities := ParseClientCapabilities([]byte(applePlatformCapabilities))
	for _, tc := range []struct {
		name   string
		target schema.Target
		want   []string
	}{
		{"Apple TV supervised", tvTarget("27.0", "supervised"), []string{"device.identifier.serial-number", "device.identifier.udid", "device.model.family", "mdm.enrollment-type", "softwareupdate.install-state"}},
		{"Apple TV device enrolment", tvTarget("27.0", "device"), []string{"device.identifier.serial-number", "device.identifier.udid", "device.model.family", "mdm.enrollment-type", "softwareupdate.install-state"}},
		{"Apple TV on the release before", tvTarget("18.3", "device"), []string{"device.identifier.serial-number", "device.identifier.udid", "device.model.family"}},
		{"Apple TV below declarative management", tvTarget("15.6", "supervised"), nil},
		{"Apple TV user enrolment", tvTarget("27.0", "user"), nil},
		{"Apple Watch supervised", watchTarget("27.0", "supervised"), []string{"device.identifier.serial-number", "device.identifier.udid", "device.model.family", "mdm.enrollment-type", "passcode.is-present", "security.lockdown-mode"}},
		{"Apple Watch on the release before", watchTarget("26.4", "supervised"), []string{"device.identifier.serial-number", "device.identifier.udid", "device.model.family", "passcode.is-present"}},
		{"Apple Watch not supervised", watchTarget("27.0", "device"), nil},
		{"Apple Watch below declarative management", watchTarget("9.6", "supervised"), nil},
		{"Apple Vision supervised", visionTarget("27.0", "supervised"), []string{"device.identifier.serial-number", "device.identifier.udid", "device.model.family", "mdm.enrollment-type", "passcode.is-present", "softwareupdate.install-state"}},
		{"Apple Vision on the release before", visionTarget("2.0", "device"), []string{"device.identifier.serial-number", "device.identifier.udid", "device.model.family", "passcode.is-present"}},
		{"Apple Vision user enrolment", visionTarget("27.0", "user"), []string{"device.model.family", "mdm.enrollment-type", "passcode.is-present"}},
		{"Apple Vision below declarative management", visionTarget("1.0", "supervised"), nil},
	} {
		payload, err := BuildStatusSubscriptionPayload(capabilities, tc.target)
		if err != nil {
			t.Fatal(err)
		}
		if tc.want == nil {
			if payload != nil {
				t.Errorf("%s subscribed: %s", tc.name, payload)
			}
			continue
		}
		if payload == nil {
			t.Errorf("%s was not subscribed", tc.name)
			continue
		}
		if got := subscribedNames(t, payload); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s subscription = %v, want %v", tc.name, got, tc.want)
		}
	}
	// A platform discriminator that was not derived, or contradicts the OS, is
	// never subscribed.
	for _, mutate := range []func(*schema.Target){
		func(target *schema.Target) { target.Platform, target.ModelFamily = "", "" },
		func(target *schema.Target) { target.Platform = "ios" },
		func(target *schema.Target) { target.OS = "iOS" },
	} {
		for _, target := range []schema.Target{tvTarget("27.0", "supervised"), watchTarget("27.0", "supervised"), visionTarget("27.0", "supervised")} {
			mutate(&target)
			if payload, err := BuildStatusSubscriptionPayload(capabilities, target); err != nil || payload != nil {
				t.Errorf("target %+v subscribed: %s %v", target, payload, err)
			}
		}
	}
}

// Authoring goes through the real validateSave, so each platform's release,
// enrolment and availability gates come from the generated support table.
func TestApplePlatformDeclarationAuthoring(t *testing.T) {
	t.Parallel()
	const (
		certificate  = "com.apple.configuration.security.certificate"
		lockSettings = "com.apple.configuration.passcode.settings"
	)
	for _, test := range []struct {
		name, declaration, payload string
		target                     schema.Target
		accepted, unavailable      bool
	}{
		{"certificate on Apple TV", certificate, `{"CredentialAssetReference":"com.example.anchor"}`, tvTarget("17.0", "device"), true, false},
		{"certificate on Apple TV below its release", certificate, `{"CredentialAssetReference":"com.example.anchor"}`, tvTarget("16.4", "device"), false, false},
		{"certificate on Apple TV user enrolment", certificate, `{"CredentialAssetReference":"com.example.anchor"}`, tvTarget("27.0", "user"), false, false},
		{"passcode on Apple TV", lockSettings, `{"RequirePasscode":true}`, tvTarget("27.0", "supervised"), false, true},
		{"certificate on a supervised watch", certificate, `{"CredentialAssetReference":"com.example.anchor"}`, watchTarget("10.0", "supervised"), true, false},
		{"certificate on an unsupervised watch", certificate, `{"CredentialAssetReference":"com.example.anchor"}`, watchTarget("27.0", "device"), false, false},
		{"passcode on a supervised watch", lockSettings, `{"RequirePasscode":true}`, watchTarget("27.0", "supervised"), true, false},
		{"watch enrolment on a watch", "com.apple.configuration.watch.enrollment", `{"EnrollmentProfileURL":"https://enrol.example.test/watch"}`, watchTarget("27.0", "supervised"), false, true},
		{"certificate on Apple Vision user enrolment", certificate, `{"CredentialAssetReference":"com.example.anchor"}`, visionTarget("27.0", "user"), true, false},
		{"passcode on Apple Vision", lockSettings, `{"RequirePasscode":true}`, visionTarget("2.0", "device"), true, false},
		{"passcode on Apple Vision below its release", lockSettings, `{"RequirePasscode":true}`, visionTarget("1.1", "device"), false, false},
		{"package on Apple Vision", "com.apple.configuration.package", `{"ManifestURL":"https://example.test/manifest.plist"}`, visionTarget("27.0", "supervised"), false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			payload, err := decodeDeclarationPayload([]byte(test.payload))
			if err != nil {
				t.Fatal(err)
			}
			err = validateSave("configuration", test.declaration, "com.example.apple", payload, test.target, false)
			if test.accepted {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if !errors.Is(err, errDeclarationValidation) {
				t.Fatalf("error = %v, want a declaration validation refusal", err)
			}
			root := schema.Validate(schema.FamilyDeclaration, test.declaration, test.target)
			if root == nil || errors.Is(root, schema.ErrUnavailableOnPlatform) != test.unavailable {
				t.Fatalf("schema refusal = %v, want unavailable-on-platform %t", root, test.unavailable)
			}
		})
	}
	// The paired iPhone keeps the watch enrolment chain: the profile URL and
	// its pinned anchor certificates.
	payload, err := decodeDeclarationPayload([]byte(`{"EnrollmentProfileURL":"https://enrol.example.test/watch","AnchorCertificateAssetReferences":["com.example.anchor"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := validateSave("configuration", "com.apple.configuration.watch.enrollment", "com.example.watch", payload, iosAuthoringTarget("17.0", "supervised"), false); err != nil {
		t.Fatalf("watch enrolment with an anchor chain refused on a supervised iPhone: %v", err)
	}
}
