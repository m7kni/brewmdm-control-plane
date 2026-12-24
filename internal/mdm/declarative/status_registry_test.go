package declarative

import (
	"reflect"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// The iOS registry at the pinned Apple schema revision. It is the generated
// result, written out once so a regeneration that changes it is reviewed.
var pinnedIOSStatusRegistry = []string{
	"account.list.caldav", "account.list.carddav", "account.list.exchange", "account.list.google", "account.list.ldap",
	"account.list.mail.incoming", "account.list.mail.outgoing", "account.list.subscribed-calendar",
	"app.managed.list",
	"device.identifier.serial-number", "device.identifier.udid",
	"device.model.family", "device.model.identifier", "device.model.marketing-name", "device.model.number",
	"device.operating-system.build-version", "device.operating-system.family", "device.operating-system.marketing-name",
	"device.operating-system.supplemental.build-version", "device.operating-system.supplemental.extra-version", "device.operating-system.version",
	"device.power.battery-health", "device.power.battery-ship-mode", "device.system.health",
	"enhanced-logging.noninteractive-eligibility", "enhanced-logging.status", "enhanced-logging.timestamp",
	"mdm.app", "mdm.enrollment-type", "mdm.is-awaiting-configuration", "mdm.is-return-to-service", "mdm.is-shared-ipad",
	"passcode.is-compliant", "passcode.is-present",
	"security.certificate.list", "security.lockdown-mode",
	"softwareupdate.beta-enrollment", "softwareupdate.device-id", "softwareupdate.failure-reason", "softwareupdate.install-reason", "softwareupdate.install-state", "softwareupdate.pending-version",
}

func TestIOSStatusRegistryIsEveryIOSStatusItemOfTheGeneratedSchema(t *testing.T) {
	t.Parallel()
	if !reflect.DeepEqual(iosStatusSubscriptionRegistry, pinnedIOSStatusRegistry) {
		t.Fatalf("iOS registry = %v", iosStatusSubscriptionRegistry)
	}
	// Every generated status item available on iOS is either subscribed or
	// excluded with a reason; nothing is silently left out.
	registry := map[string]bool{}
	for _, name := range iosStatusSubscriptionRegistry {
		registry[name] = true
	}
	for _, item := range schema.Items {
		if item.Family != schema.FamilyStatusItem || item.Path != "" {
			continue
		}
		available := statusItemAvailable(item.Support, "iOS")
		_, excluded := statusSubscriptionExclusions[item.Name]
		test := strings.HasPrefix(item.Name, "test.")
		switch {
		case available && !excluded && !test && !registry[item.Name]:
			t.Errorf("iOS status item %s is neither subscribed nor excluded", item.Name)
		case !available && registry[item.Name]:
			t.Errorf("%s is subscribed but not available on iOS", item.Name)
		case (excluded || test) && registry[item.Name]:
			t.Errorf("excluded item %s is subscribed", item.Name)
		}
	}
	for name, reason := range statusSubscriptionExclusions {
		if reason == "" {
			t.Errorf("exclusion %s has no reason", name)
		}
	}
	// The Mac-only items never reach an iPhone.
	for _, name := range []string{"package.list", "diskmanagement.filevault.enabled", "services.background-task", "migration-assistant.state", "content-cache.info"} {
		if registry[name] {
			t.Errorf("Mac-only %s is in the iOS registry", name)
		}
	}
}

// The registry follows the generated table: a new iOS status item is
// subscribed and a removed or unavailable one is not, with no edit here.
func TestIOSStatusRegistryFollowsTheSchemaTable(t *testing.T) {
	t.Parallel()
	support := func(introduced, removed string) []schema.Support {
		return []schema.Support{{OS: "macOS", Introduced: "13.0"}, {OS: "iOS", Introduced: introduced, Removed: removed}}
	}
	items := []schema.Item{
		{Family: schema.FamilyStatusItem, Name: "future.item", Support: support("28.0", "")},
		{Family: schema.FamilyStatusItem, Name: "future.item", Path: "future.item", Support: support("28.0", "")},
		{Family: schema.FamilyStatusItem, Name: "gone.item", Support: support("15.0", "17.0")},
		{Family: schema.FamilyStatusItem, Name: "mac.only", Support: support("n/a", "")},
		{Family: schema.FamilyStatusItem, Name: "test.anything", Support: support("16.0", "")},
		{Family: schema.FamilyStatusItem, Name: "mdm.push-magic", Support: support("27.0", "")},
		{Family: schema.FamilyDeclaration, Name: "com.apple.configuration.other", Support: support("16.0", "")},
	}
	if got := generatedStatusSubscriptionRegistry(items, "iOS"); !reflect.DeepEqual(got, []string{"future.item"}) {
		t.Fatalf("generated = %v", got)
	}
}

func TestEnhancedLoggingEligibilitySubscriptionMatchesAppleTarget(t *testing.T) {
	t.Parallel()
	const eligibility = "enhanced-logging.noninteractive-eligibility"
	advertised := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["enhanced-logging.noninteractive-eligibility","enhanced-logging.applecare-token"]}}`))
	macUser := func(version, enrollment string) schema.Target {
		target := macTarget(version, enrollment)
		target.Channel, target.Scope = "user", "user"
		return target
	}
	sharedIPad := iosTarget("27.2", "supervised")
	sharedIPad.ModelFamily, sharedIPad.SharedIPad = "iPad", true
	sharedIPadUser := sharedIPad
	sharedIPadUser.Channel, sharedIPadUser.Scope = "user", "user"
	cases := []struct {
		label  string
		target schema.Target
		want   bool
	}{
		{"supervised Mac user scope", macUser("27.2", "supervised"), true},
		{"supervised Mac system scope", macTarget("27.2", "supervised"), false},
		{"Mac below floor", macUser("27.1", "supervised"), false},
		{"Mac User Enrollment", macUser("27.2", "user"), false},
		{"supervised iPhone system scope", iosTarget("27.2", "supervised"), true},
		{"iPhone below floor", iosTarget("27.1", "supervised"), false},
		{"unsupervised iPhone", iosTarget("27.2", "device"), false},
		{"iPhone User Enrollment", iosTarget("27.2", "user"), false},
		{"Shared iPad system scope", sharedIPad, true},
		{"Shared iPad user scope", sharedIPadUser, false},
		{"tvOS not a subscribed platform", schema.Target{OS: "tvOS", OSVersion: "27.2", Channel: "device", Scope: "system", Enrollment: "supervised"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			payload, err := BuildStatusSubscriptionPayload(advertised, tc.target)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.want {
				if payload != nil {
					t.Fatalf("target must not be subscribed: %s", payload)
				}
				return
			}
			if got := subscribedNames(t, payload); !reflect.DeepEqual(got, []string{eligibility}) {
				t.Fatalf("want only the eligibility fact (never the token), got %v", got)
			}
		})
	}
}

// User Enrollment stays within Apple's limits: the generated allowed
// enrolments withhold the device identifiers and battery health, and the
// software-update items, from a personally owned iPhone even when advertised.
func TestIOSUserEnrollmentSubscriptionFollowsTheGeneratedEnrolmentTypes(t *testing.T) {
	t.Parallel()
	capabilities := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["device.identifier.serial-number","device.identifier.udid","device.power.battery-health","softwareupdate.install-state","security.lockdown-mode","app.managed.list","device.model.marketing-name"]}}`))
	cases := map[string][]string{
		"supervised": {"app.managed.list", "device.identifier.serial-number", "device.identifier.udid", "device.model.marketing-name", "device.power.battery-health", "security.lockdown-mode", "softwareupdate.install-state"},
		"device":     {"app.managed.list", "device.identifier.serial-number", "device.identifier.udid", "device.model.marketing-name", "device.power.battery-health", "softwareupdate.install-state"},
		"user":       {"app.managed.list", "device.model.marketing-name"},
	}
	for enrollment, want := range cases {
		payload, err := BuildStatusSubscriptionPayload(capabilities, iosTarget("27.0", enrollment))
		if err != nil {
			t.Fatal(err)
		}
		if got := subscribedNames(t, payload); !reflect.DeepEqual(got, want) {
			t.Errorf("%s subscription = %v, want %v", enrollment, got, want)
		}
	}
}

// The three status items that carry credential material are never retained as
// facts or typed items, even when a device reports one unprompted: secrets
// never go in stored evidence. Apple's test.* protocol items are not
// subscribed on any platform.
func TestProjectStatusReportNeverRetainsCredentialStatusItems(t *testing.T) {
	t.Parallel()
	const secret = "synthetic-credential-value"
	credential := []string{"enhanced-logging.applecare-token", "mdm.push-magic", "mdm.push-token"}
	items := statusItems()
	for _, name := range credential {
		if _, excluded := statusSubscriptionExclusions[name]; !excluded {
			t.Fatalf("%s is not a named subscription exclusion", name)
		}
		if _, known := items.names[name]; !known {
			t.Fatalf("%s is not a generated status item", name)
		}
		report := `{"StatusItems":{"` + name + `":"` + secret + `","passcode.is-present":true},"Errors":[],"FullReport":true}`
		projection, err := ProjectStatusReport([]byte(report))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, fact := range projection.Facts {
			if fact.Path == name || strings.Contains(string(fact.Value), secret) {
				t.Errorf("%s: credential retained as fact %q", name, fact.Path)
			}
		}
		for _, item := range projection.Items {
			if item.Name == name || strings.Contains(string(item.Value), secret) {
				t.Errorf("%s: credential retained as typed item", name)
			}
		}
		if projection.DroppedTally != 1 || len(projection.Facts) != 1 || projection.Facts[0].Path != "passcode.is-present" {
			t.Errorf("%s: dropped=%d facts=%#v, want only the passcode fact and one drop", name, projection.DroppedTally, projection.Facts)
		}
	}
}

func TestAppleTestStatusItemsAreNeverSubscribed(t *testing.T) {
	t.Parallel()
	tests := 0
	for _, item := range schema.Items {
		if item.Family == schema.FamilyStatusItem && item.Path == "" && strings.HasPrefix(item.Name, "test.") {
			tests++
		}
	}
	if tests != 7 {
		t.Fatalf("Apple test status items = %d, want 7", tests)
	}
	registries := map[string][]string{
		"macOS": statusSubscriptionRegistry, "iOS": iosStatusSubscriptionRegistry, "tvOS": tvosStatusSubscriptionRegistry,
		"watchOS": watchosStatusSubscriptionRegistry, "visionOS": visionosStatusSubscriptionRegistry,
	}
	for platform, registry := range registries {
		for _, name := range registry {
			if strings.HasPrefix(name, "test.") {
				t.Errorf("%s registry subscribes %s", platform, name)
			}
		}
	}
}
