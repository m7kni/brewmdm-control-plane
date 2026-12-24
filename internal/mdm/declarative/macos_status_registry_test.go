package declarative

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// The macOS registry at the pinned Apple schema revision, written out once so a
// regeneration that changes it is reviewed.
var pinnedMacOSStatusRegistry = []string{
	"account.list.caldav", "account.list.carddav", "account.list.exchange", "account.list.google", "account.list.ldap",
	"account.list.mail.incoming", "account.list.mail.outgoing", "account.list.subscribed-calendar",
	"app.managed.list",
	"content-cache.info", "content-cache.parents", "content-cache.peers", "content-cache.status",
	"device.identifier.serial-number", "device.identifier.udid",
	"device.model.family", "device.model.identifier", "device.model.marketing-name", "device.model.number",
	"device.operating-system.build-version", "device.operating-system.family", "device.operating-system.marketing-name",
	"device.operating-system.supplemental.build-version", "device.operating-system.supplemental.extra-version", "device.operating-system.version",
	"device.power.battery-health",
	"diskmanagement.filevault.enabled",
	"enhanced-logging.noninteractive-eligibility", "enhanced-logging.status", "enhanced-logging.timestamp",
	"mdm.enrollment-type", "mdm.is-awaiting-configuration",
	"migration-assistant.report", "migration-assistant.state",
	"package.list",
	"screensharing.connection.group.unresolved-connection",
	"security.certificate.list", "security.lockdown-mode",
	"services.background-task",
	"softwareupdate.beta-enrollment", "softwareupdate.device-id", "softwareupdate.failure-reason", "softwareupdate.install-reason", "softwareupdate.install-state", "softwareupdate.pending-version",
}

// macOSAvailable is written independently of the generator: an item is a Mac
// item when the generated table has a macOS entry that is introduced and not removed.
func macOSAvailable(item schema.Item) bool {
	for _, entry := range item.Support {
		if entry.OS == "macOS" {
			return entry.Introduced != "" && entry.Introduced != "n/a" && (entry.Removed == "" || entry.Removed == "n/a")
		}
	}
	return false
}

// BMC-0449: the macOS subscription is every status item the pinned Apple
// schema makes available on macOS, minus credentials, test items and the
// protocol channel's own items. Nothing macOS supports is left out silently.
func TestMacOSStatusRegistryIsEveryMacOSStatusItemOfTheGeneratedSchema(t *testing.T) {
	t.Parallel()
	if !reflect.DeepEqual(statusSubscriptionRegistry, pinnedMacOSStatusRegistry) {
		t.Fatalf("macOS registry = %v", statusSubscriptionRegistry)
	}
	registry := map[string]bool{}
	for _, name := range statusSubscriptionRegistry {
		registry[name] = true
	}
	for _, item := range schema.Items {
		if item.Family != schema.FamilyStatusItem || item.Path != "" {
			continue
		}
		available := macOSAvailable(item)
		_, excluded := statusSubscriptionExclusions[item.Name]
		test := strings.HasPrefix(item.Name, "test.")
		switch {
		case available && !excluded && !test && !registry[item.Name]:
			t.Errorf("macOS status item %s is neither subscribed nor excluded", item.Name)
		case !available && registry[item.Name]:
			t.Errorf("%s is subscribed but not available on macOS", item.Name)
		case (excluded || test) && registry[item.Name]:
			t.Errorf("excluded item %s is subscribed", item.Name)
		}
	}
	// Credentials are never subscribed on any platform.
	for _, name := range []string{"mdm.push-magic", "mdm.push-token", "enhanced-logging.applecare-token", "status-reason", "management.declarations", "management.client-capabilities"} {
		if registry[name] {
			t.Errorf("%s is in the macOS registry", name)
		}
	}
	// The iOS-only items never reach a Mac.
	for _, name := range []string{"passcode.is-compliant", "passcode.is-present", "mdm.is-return-to-service", "mdm.is-shared-ipad", "mdm.app", "device.system.health"} {
		if registry[name] {
			t.Errorf("iOS-only %s is in the macOS registry", name)
		}
	}
}

// A test fails when a typed item that macOS supports is missing from the Mac
// subscription: the typed registry is read, not a list kept here.
func TestEveryMacOSSupportedTypedItemIsSubscribed(t *testing.T) {
	t.Parallel()
	supported := map[string]bool{}
	for _, item := range schema.Items {
		if item.Family == schema.FamilyStatusItem && item.Path == "" && macOSAvailable(item) {
			supported[item.Name] = true
		}
	}
	registry := map[string]bool{}
	for _, name := range statusSubscriptionRegistry {
		registry[name] = true
	}
	for _, definition := range statusfacts.Definitions() {
		if supported[definition.Name] && !registry[definition.Name] {
			t.Errorf("typed item %s is supported on macOS and not subscribed", definition.Name)
		}
		if !supported[definition.Name] && registry[definition.Name] {
			t.Errorf("typed item %s is subscribed on macOS but unsupported there", definition.Name)
		}
	}
}

func TestMacOSStatusRegistryFollowsTheSchemaTable(t *testing.T) {
	t.Parallel()
	support := func(introduced, removed string) []schema.Support {
		return []schema.Support{{OS: "iOS", Introduced: "16.0"}, {OS: "macOS", Introduced: introduced, Removed: removed}}
	}
	items := []schema.Item{
		{Family: schema.FamilyStatusItem, Name: "future.item", Support: support("28.0", "")},
		{Family: schema.FamilyStatusItem, Name: "future.item", Path: "future.item", Support: support("28.0", "")},
		{Family: schema.FamilyStatusItem, Name: "gone.item", Support: support("14.0", "26.0")},
		{Family: schema.FamilyStatusItem, Name: "ios.only", Support: support("n/a", "")},
		{Family: schema.FamilyStatusItem, Name: "test.anything", Support: support("13.0", "")},
		{Family: schema.FamilyStatusItem, Name: "enhanced-logging.applecare-token", Support: support("27.0", "")},
		{Family: schema.FamilyDeclaration, Name: "com.apple.configuration.other", Support: support("13.0", "")},
	}
	if got := generatedStatusSubscriptionRegistry(items, "macOS"); !reflect.DeepEqual(got, []string{"future.item"}) {
		t.Fatalf("generated = %v", got)
	}
}

func macTarget(version, enrollment string) schema.Target {
	return schema.Target{OS: "macOS", OSVersion: version, Channel: "device", Enrollment: enrollment, Scope: "system", Platform: "macos", ModelFamily: "Mac", SupervisionKnown: true, Supervised: enrollment == "supervised"}
}

// The per-target verdict stays the generated support table's: the widened
// registry never asks a Mac below an item's OS floor, or an enrolment type the
// item does not allow, for it, however much the device advertises.
func TestMacOSStatusSubscriptionRespectsOSFloorsAndEnrolmentTypes(t *testing.T) {
	t.Parallel()
	capabilities := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["device.identifier.serial-number","device.model.family","device.operating-system.version","device.power.battery-health","enhanced-logging.status","content-cache.status","enhanced-logging.applecare-token","mdm.push-token","mdm.push-magic","passcode.is-present","test.string-value"]}}`))
	cases := []struct {
		version, enrollment string
		want                []string
	}{
		{"27.0", "supervised", []string{"content-cache.status", "device.identifier.serial-number", "device.model.family", "device.operating-system.version", "device.power.battery-health"}},
		// Below the macOS 27 floor of enhanced logging and the content cache,
		// and below the macOS 14.4 floor of battery health.
		{"14.0", "supervised", []string{"device.identifier.serial-number", "device.model.family", "device.operating-system.version"}},
		{"14.4", "supervised", []string{"device.identifier.serial-number", "device.model.family", "device.operating-system.version", "device.power.battery-health"}},
		// User Enrollment: the identifiers, battery and the supervised-only items are withheld.
		{"27.0", "user", []string{"device.model.family", "device.operating-system.version"}},
	}
	// Enhanced logging is a user-scope item on macOS (Apple's AllowedScopes):
	// the system-scope device channel is never asked for it, while the typed
	// ingest filter, which has no scope, still admits it for a Mac.
	user := macTarget("27.0", "supervised")
	user.Channel, user.Scope = "user", "user"
	payload, err := BuildStatusSubscriptionPayload(capabilities, user)
	if err != nil {
		t.Fatal(err)
	}
	if got := subscribedNames(t, payload); !slices.Contains(got, "enhanced-logging.status") {
		t.Errorf("macOS user-scope subscription = %v", got)
	}
	if !slices.Contains(StatusItemsForTarget(macTarget("27.0", "supervised")), "enhanced-logging.status") {
		t.Error("the Mac typed ingest filter withholds enhanced-logging.status")
	}
	for _, c := range cases {
		payload, err := BuildStatusSubscriptionPayload(capabilities, macTarget(c.version, c.enrollment))
		if err != nil {
			t.Fatal(err)
		}
		if got := subscribedNames(t, payload); !reflect.DeepEqual(got, c.want) {
			t.Errorf("macOS %s %s subscription = %v, want %v", c.version, c.enrollment, got, c.want)
		}
	}
}
