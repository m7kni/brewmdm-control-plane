package softwareupdate

import (
	"encoding/json"
	"reflect"
	"testing"
)

// jsonView reads the published JSON of one device, so the checks hold for the
// wire contract the operator console consumes and not only for Go fields.
func jsonView(t *testing.T, device DeviceView) map[string]any {
	t.Helper()
	raw, err := json.Marshal(device)
	if err != nil {
		t.Fatal(err)
	}
	var view map[string]any
	if err = json.Unmarshal(raw, &view); err != nil {
		t.Fatal(err)
	}
	return view
}
func wireBehaviour(t *testing.T, device DeviceView) (enforcement, notifications string) {
	t.Helper()
	behaviour, ok := jsonView(t, device)["behaviour"].(map[string]any)
	if !ok {
		t.Fatalf("device carries no behaviour object: %+v", jsonView(t, device))
	}
	enforcement, _ = behaviour["enforcement"].(string)
	notifications, _ = behaviour["notifications"].(string)
	return enforcement, notifications
}

func TestPreviewStatesWhichNotificationAndEnforcementBehavioursAreActive(t *testing.T) {
	cases := []struct {
		name                       string
		effective                  []PolicyRef
		settings                   string
		enforcement, notifications string
	}{
		{"laptop shows every reminder", refs(laptopWorkload, "s"), `{"Notifications":true}`, "active", "all"},
		{"server hides the reminder and still enforces", refs(serverWorkload, "s"), `{"Notifications":false}`, "active", "final-hour-and-restart-countdown"},
		{"silent settings leave the reminder unspecified", refs(serverWorkload, "s"), `{"Deferrals":{"MajorPeriodInDays":10,"MinorPeriodInDays":10}}`, "active", "unspecified"},
		{"a hidden reminder alone enforces nothing", refs("s"), `{"Notifications":false}`, "none", "not-applicable"},
		{"enforcement without settings", refs(serverWorkload), ``, "active", "unspecified"},
		{"nothing at all", nil, ``, "none", "not-applicable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := previewInput(t, DeviceInput{ID: "d", Role: "server", Effective: tc.effective})
			if tc.settings != "" {
				input.Policies = append(input.Policies, PolicyInput{WorkloadID: "s", DeclarationType: SettingsDeclarationType, Payload: []byte(tc.settings)})
			}
			enforcement, notifications := wireBehaviour(t, BuildPreview(input).Devices[0])
			if enforcement != tc.enforcement || notifications != tc.notifications {
				t.Fatalf("behaviour=%s/%s want %s/%s", enforcement, notifications, tc.enforcement, tc.notifications)
			}
		})
	}
}

func TestPreviewBehaviourNamesConflictsAndUnreadablePolicies(t *testing.T) {
	cases := []struct {
		name                       string
		effective                  []PolicyRef
		policies                   []PolicyInput
		enforcement, notifications string
	}{
		{"two enforcements for one target", refs(laptopWorkload, serverWorkload, laptopSettings), nil, "conflict", "all"},
		{"two settings declarations", refs(serverWorkload, laptopSettings, serverSettings), nil, "active", "conflict"},
		{"unreadable enforcement", refs("broken", laptopSettings), []PolicyInput{{WorkloadID: "broken", DeclarationType: EnforcementDeclarationType, Payload: []byte(`{}`)}}, "unknown", "unknown"},
		{"unreadable settings", refs(serverWorkload, "broken"), []PolicyInput{{WorkloadID: "broken", DeclarationType: SettingsDeclarationType, Payload: []byte(`{`)}}, "active", "unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := previewInput(t, DeviceInput{ID: "d", Role: "server", Effective: tc.effective})
			input.Policies = append(input.Policies, tc.policies...)
			enforcement, notifications := wireBehaviour(t, BuildPreview(input).Devices[0])
			if enforcement != tc.enforcement || notifications != tc.notifications {
				t.Fatalf("behaviour=%s/%s want %s/%s", enforcement, notifications, tc.enforcement, tc.notifications)
			}
		})
	}
}

// Hiding the reminder is a settings change: every enforcement fact a device
// reports must be identical with the reminder shown and hidden.
func TestHidingTheReminderLeavesEveryEnforcementFactUnchanged(t *testing.T) {
	build := func(notifications string) DeviceView {
		input := previewInput(t, DeviceInput{ID: "d", Role: "server", Effective: refs(serverWorkload, "s"), Facts: updateFacts("26.6.2", "25G83", "J700AP"), BootstrapTokenRequired: yes(), BootstrapEscrowed: true})
		input.Policies = append(input.Policies, PolicyInput{WorkloadID: "s", DeclarationType: SettingsDeclarationType, Payload: []byte(`{"Notifications":` + notifications + `,"Deferrals":{"MajorPeriodInDays":10,"MinorPeriodInDays":10}}`)})
		return BuildPreview(input).Devices[0]
	}
	shown, hidden := build("true"), build("false")
	if shown.Notifications != "enabled" || hidden.Notifications != "suppressed" {
		t.Fatalf("reminder states: %s %s", shown.Notifications, hidden.Notifications)
	}
	if !reflect.DeepEqual(shown.Enforcement, hidden.Enforcement) || !reflect.DeepEqual(shown.Targets, hidden.Targets) || !reflect.DeepEqual(shown.Deadline, hidden.Deadline) || !reflect.DeepEqual(shown.Applicability, hidden.Applicability) || !reflect.DeepEqual(shown.DelayDays, hidden.DelayDays) {
		t.Fatalf("hiding the reminder moved enforcement:\nshown  %+v\nhidden %+v", shown, hidden)
	}
	if hidden.Enforcement.State != "single" || hidden.Deadline == nil || hidden.Applicability.State != "applicable" {
		t.Fatalf("hidden reminder switched enforcement off: %+v", hidden)
	}
}

func outsideCohort(t *testing.T, device DeviceView) []PolicyRef {
	t.Helper()
	value, ok := jsonView(t, device)["outsideCohort"]
	if !ok {
		t.Fatalf("device carries no outsideCohort: %+v", jsonView(t, device))
	}
	raw, _ := json.Marshal(value)
	var refs []PolicyRef
	if err := json.Unmarshal(raw, &refs); err != nil {
		t.Fatal(err)
	}
	return refs
}

func TestPreviewExplainsAPolicyFromAnotherCohort(t *testing.T) {
	input := previewInput(t,
		// A Mac that moved to the server cohort while the laptop policy stayed in force.
		DeviceInput{ID: "moved", Role: "server", Effective: refs(laptopWorkload, laptopSettings)},
		DeviceInput{ID: "home", Role: "server", Effective: refs(serverWorkload, serverSettings)},
		DeviceInput{ID: "unknown-role", Role: "", Effective: refs(laptopWorkload)},
	)
	input.Policies = append(input.Policies, PolicyInput{WorkloadID: "everyone", DeclarationType: SettingsDeclarationType, Payload: []byte(`{"Notifications":true}`)})
	input.Devices = append(input.Devices, DeviceInput{ID: "any-cohort", Role: "server", Effective: refs("everyone")})
	preview := BuildPreview(input)
	if got := outsideCohort(t, deviceByID(t, preview, "moved")); !reflect.DeepEqual(got, refs(laptopWorkload, laptopSettings)) {
		t.Fatalf("the moved device does not say its policies belong to another cohort: %+v", got)
	}
	for _, id := range []string{"home", "unknown-role", "any-cohort"} {
		if got := outsideCohort(t, deviceByID(t, preview, id)); len(got) != 0 {
			t.Fatalf("%s: a policy that fits (or cannot be judged) reads as foreign: %+v", id, got)
		}
	}
}

// macOS never honours Deferrals.CombinedPeriodInDays (pinned schema: introduced
// "n/a"; the per-class periods from 15.0), so only the per-class periods can be
// the delay in force.
func TestPreviewDelaysFollowThePerClassPeriodsOnMacOS(t *testing.T) {
	cases := []struct {
		name, settings, state string
		days                  *int64
		reason                bool
		perClass, notApp      int
		unspecified           int
	}{
		{"combined alone is not applicable", `{"Deferrals":{"CombinedPeriodInDays":10}}`, "not-applicable", nil, true, 0, 1, 0},
		{"major and minor agree", `{"Deferrals":{"MajorPeriodInDays":10,"MinorPeriodInDays":10}}`, "configured", ptr(10), false, 0, 0, 0},
		{"major, minor and system agree", `{"Deferrals":{"MajorPeriodInDays":10,"MinorPeriodInDays":10,"SystemPeriodInDays":10}}`, "configured", ptr(10), false, 0, 0, 0},
		{"major and minor differ", `{"Deferrals":{"MajorPeriodInDays":10,"MinorPeriodInDays":7}}`, "per-class", nil, false, 1, 0, 0},
		{"system differs from major and minor", `{"Deferrals":{"MajorPeriodInDays":10,"MinorPeriodInDays":10,"SystemPeriodInDays":3}}`, "per-class", nil, false, 1, 0, 0},
		{"a single set period is the delay", `{"Deferrals":{"MajorPeriodInDays":10}}`, "configured", ptr(10), false, 0, 0, 0},
		{"per-class wins over a combined period", `{"Deferrals":{"CombinedPeriodInDays":10,"MajorPeriodInDays":2,"SystemPeriodInDays":3}}`, "per-class", nil, true, 1, 0, 0},
		{"agreeing per-class periods win over combined", `{"Deferrals":{"CombinedPeriodInDays":99,"MajorPeriodInDays":5,"MinorPeriodInDays":5}}`, "configured", ptr(5), true, 0, 0, 0},
		{"no delay at all", `{"Notifications":false}`, "unspecified", nil, false, 0, 0, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := previewInput(t, DeviceInput{ID: "d", Role: "server", Effective: refs("s")})
			input.Policies = append(input.Policies, PolicyInput{WorkloadID: "s", DeclarationType: SettingsDeclarationType, Payload: []byte(tc.settings)})
			preview := BuildPreview(input)
			device, role := preview.Devices[0], roleByName(t, preview, "server")
			if device.DelayState != tc.state || role.DelayPerClass != tc.perClass || role.DelayNotApplicable != tc.notApp || role.DelayUnspecified != tc.unspecified {
				t.Fatalf("delayState=%s perClass=%d notApplicable=%d unspecified=%d want %s/%d/%d/%d", device.DelayState, role.DelayPerClass, role.DelayNotApplicable, role.DelayUnspecified, tc.state, tc.perClass, tc.notApp, tc.unspecified)
			}
			if !reflect.DeepEqual(device.DelayDays, tc.days) {
				t.Fatalf("delayDays=%v want %v", device.DelayDays, tc.days)
			}
			if reason, _ := jsonView(t, device)["delayReason"].(string); tc.reason != (reason == "combined-period-not-supported-on-macos") {
				t.Fatalf("delayReason=%q want present=%v", reason, tc.reason)
			}
		})
	}
}
func ptr(v int64) *int64 { return &v }

// Any policy type other than the settings declaration that cannot be read may be
// an enforcement, so it leaves enforcement unknown; an unreadable settings
// declaration still does not.
func TestPreviewUnreadablePolicyOfAnotherTypeLeavesEnforcementUnknown(t *testing.T) {
	input := previewInput(t, DeviceInput{ID: "d", Role: "server", Effective: refs(serverWorkload, "other")})
	input.Policies = append(input.Policies, PolicyInput{WorkloadID: "other", DeclarationType: "com.apple.configuration.softwareupdate.unrecognised", Payload: []byte(`{}`)})
	device := BuildPreview(input).Devices[0]
	if device.Enforcement.State != "unknown" || device.Applicability.State != "unknown" {
		t.Fatalf("an unreadable policy of unknown type must not leave enforcement active: %+v", device.Enforcement)
	}
}

// cohort.Evaluate lets an explicit per-device inclusion override the role
// selection, so such a policy is in the device's cohort whatever its roles say.
func TestPreviewOutsideCohortHonoursExplicitDeviceInclusion(t *testing.T) {
	input := previewInput(t,
		DeviceInput{ID: "included", Role: "server", Effective: refs("laptop-only")},
		DeviceInput{ID: "excluded", Role: "server", Effective: refs("laptop-only-excluded")},
	)
	input.Policies = append(input.Policies,
		PolicyInput{WorkloadID: "laptop-only", DeclarationType: EnforcementDeclarationType, Roles: []string{"laptop"}, Exceptions: map[string]bool{"included": true}, Payload: []byte(`{"TargetOSVersion":"27.0.1","TargetLocalDateTime":"2026-10-20T09:00:00"}`)},
		PolicyInput{WorkloadID: "laptop-only-excluded", DeclarationType: EnforcementDeclarationType, Roles: []string{"laptop"}, Exceptions: map[string]bool{"excluded": false}, Payload: []byte(`{"TargetOSVersion":"27.0.1","TargetLocalDateTime":"2026-10-20T09:00:00"}`)},
	)
	preview := BuildPreview(input)
	if got := outsideCohort(t, deviceByID(t, preview, "included")); len(got) != 0 {
		t.Fatalf("a device included by exception reads as outside its cohort: %+v", got)
	}
	if got := outsideCohort(t, deviceByID(t, preview, "excluded")); !reflect.DeepEqual(got, refs("laptop-only-excluded")) {
		t.Fatalf("an exception that excludes does not make the device a member: %+v", got)
	}
}
