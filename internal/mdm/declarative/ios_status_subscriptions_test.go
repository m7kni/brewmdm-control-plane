package declarative

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// Constructed from the pinned Apple schema (management.client-capabilities and
// the passcode status items), not from a device recording.
const iosSubscriptionCapabilities = `{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["passcode.is-compliant","passcode.is-present","device.operating-system.version","app.managed.list","account.list.exchange","security.certificate.list","package.list"]}}`

func iosTarget(version, enrollment string) schema.Target {
	return schema.Target{OS: "iOS", OSVersion: version, Channel: "device", Enrollment: enrollment, Scope: "system", Platform: "ios", ModelFamily: "iPhone", SupervisionKnown: true, Supervised: enrollment == "supervised"}
}

func subscribedNames(t *testing.T, payload []byte) []string {
	t.Helper()
	var document struct{ StatusItems []struct{ Name string } }
	if err := json.Unmarshal(payload, &document); err != nil {
		t.Fatalf("payload %s: %v", payload, err)
	}
	names := []string{}
	for _, item := range document.StatusItems {
		names = append(names, item.Name)
	}
	return names
}

// BMC-0439: an iOS enrolment is subscribed to everything it advertises that
// the generated iOS registry and support table allow, including the managed-app,
// account and certificate lists. A Mac-only item (package.list) is never asked.
func TestIOSStatusSubscriptionCarriesEveryAdvertisedIOSItem(t *testing.T) {
	t.Parallel()
	capabilities := ParseClientCapabilities([]byte(iosSubscriptionCapabilities))
	want := map[string][]string{
		"supervised": {"account.list.exchange", "app.managed.list", "device.operating-system.version", "passcode.is-compliant", "passcode.is-present", "security.certificate.list"},
		"device":     {"account.list.exchange", "app.managed.list", "device.operating-system.version", "passcode.is-compliant", "passcode.is-present", "security.certificate.list"},
		"user":       {"account.list.exchange", "app.managed.list", "device.operating-system.version", "passcode.is-compliant", "passcode.is-present", "security.certificate.list"},
	}
	for enrollment, names := range want {
		payload, err := BuildStatusSubscriptionPayload(capabilities, iosTarget("27.0", enrollment))
		if err != nil {
			t.Fatal(err)
		}
		if got := subscribedNames(t, payload); !reflect.DeepEqual(got, names) {
			t.Fatalf("%s subscription = %v", enrollment, got)
		}
	}
	// Only what the device advertises is requested, and the generated floor
	// still applies: app.managed.list is iOS 17.2 and later.
	one := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["passcode.is-present","app.managed.list"]}}`))
	for version, names := range map[string][]string{"26.0": {"app.managed.list", "passcode.is-present"}, "17.1": {"passcode.is-present"}} {
		payload, err := BuildStatusSubscriptionPayload(one, iosTarget(version, "supervised"))
		if err != nil {
			t.Fatal(err)
		}
		if got := subscribedNames(t, payload); !reflect.DeepEqual(got, names) {
			t.Fatalf("iOS %s advertised subset = %v", version, got)
		}
	}
}

func TestIOSStatusSubscriptionFailsClosed(t *testing.T) {
	t.Parallel()
	capabilities := ParseClientCapabilities([]byte(iosSubscriptionCapabilities))
	for name, mutate := range map[string]func(*schema.Target, *ClientCapabilities){
		"below every advertised item floor": func(target *schema.Target, _ *ClientCapabilities) { target.OSVersion = "14.0" },
		"platform not derived":              func(target *schema.Target, _ *ClientCapabilities) { target.Platform = "" },
		"platform contradicts the OS":       func(target *schema.Target, _ *ClientCapabilities) { target.Platform = "macos" },
		"unknown OS version":                func(target *schema.Target, _ *ClientCapabilities) { target.OSVersion = "" },
		"pair not advertised": func(_ *schema.Target, caps *ClientCapabilities) {
			*caps = ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"]},"status-items":["passcode.is-compliant"]}}`))
		},
		"only Mac-only items advertised": func(_ *schema.Target, caps *ClientCapabilities) {
			*caps = ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["package.list","diskmanagement.filevault.enabled"]}}`))
		},
		"capabilities not reported": func(_ *schema.Target, caps *ClientCapabilities) { *caps = ParseClientCapabilities([]byte(`{}`)) },
	} {
		target, caps := iosTarget("27.0", "supervised"), capabilities
		mutate(&target, &caps)
		if payload, err := BuildStatusSubscriptionPayload(caps, target); err != nil || payload != nil {
			t.Errorf("%s did not fail closed: %s %v", name, payload, err)
		}
	}
	// Other Apple platforms never receive the iOS list.
	for _, os := range []string{"tvOS", "visionOS", "watchOS", ""} {
		target := iosTarget("27.0", "supervised")
		target.OS = os
		if payload, err := BuildStatusSubscriptionPayload(capabilities, target); err != nil || payload != nil {
			t.Errorf("%q target subscribed: %s %v", os, payload, err)
		}
	}
}

// The Mac registry is unchanged: the passcode facts are iOS-only in Apple's
// schema, so a Mac that advertises them is never asked for them.
func TestMacStatusSubscriptionNeverRequestsPasscodeFacts(t *testing.T) {
	t.Parallel()
	capabilities := ParseClientCapabilities([]byte(iosSubscriptionCapabilities))
	mac := schema.Target{OS: "macOS", OSVersion: "27.0", Channel: "device", Enrollment: "supervised", Scope: "system", Platform: "macos", ModelFamily: "Mac", SupervisionKnown: true, Supervised: true}
	payload, err := BuildStatusSubscriptionPayload(capabilities, mac)
	if err != nil {
		t.Fatal(err)
	}
	got := subscribedNames(t, payload)
	for _, name := range got {
		if name == "passcode.is-compliant" || name == "passcode.is-present" {
			t.Fatalf("Mac subscribed to %s: %v", name, got)
		}
	}
	if !reflect.DeepEqual(got, []string{"app.managed.list", "device.operating-system.version", "package.list", "security.certificate.list"}) {
		t.Fatalf("Mac subscription changed: %v", got)
	}
}
