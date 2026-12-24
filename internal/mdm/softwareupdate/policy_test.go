package softwareupdate

import "testing"

func TestParseEnforcementPolicyKeepsDeviceLocalDeadline(t *testing.T) {
	policy, err := ParsePolicy(EnforcementDeclarationType, []byte(`{"TargetOSVersion":"27.0.1","TargetBuildVersion":"26A434","TargetLocalDateTime":"2026-12-01T18:00:00","DetailsURL":"https://example.test/x"}`))
	if err != nil || policy.Kind != PolicyEnforcement || policy.Enforcement == nil {
		t.Fatalf("enforcement not parsed: %+v %v", policy, err)
	}
	e := policy.Enforcement
	if e.TargetOSVersion != "27.0.1" || e.TargetBuildVersion == nil || *e.TargetBuildVersion != "26A434" || e.TargetLocalDateTime != "2026-12-01T18:00:00" || e.DeadlineBasis != "device-local" {
		t.Fatalf("deadline must stay a device-local wall-clock value: %+v", e)
	}
}
func TestParseEnforcementPolicyRefusesMalformedValues(t *testing.T) {
	for name, payload := range map[string]string{
		"offset deadline":   `{"TargetOSVersion":"27.1","TargetLocalDateTime":"2026-12-01T18:00:00Z"}`,
		"missing deadline":  `{"TargetOSVersion":"27.1"}`,
		"missing version":   `{"TargetLocalDateTime":"2026-12-01T18:00:00"}`,
		"non numeric":       `{"TargetOSVersion":"twenty-seven","TargetLocalDateTime":"2026-12-01T18:00:00"}`,
		"not an object":     `[]`,
		"trailing document": `{"TargetOSVersion":"27.1","TargetLocalDateTime":"2026-12-01T18:00:00"} {}`,
	} {
		if policy, err := ParsePolicy(EnforcementDeclarationType, []byte(payload)); err == nil {
			t.Fatalf("%s accepted: %+v", name, policy)
		}
	}
}
func TestParseSettingsPolicySeparatesDelayFromNotifications(t *testing.T) {
	policy, err := ParsePolicy(SettingsDeclarationType, []byte(`{"Notifications":false,"Deferrals":{"CombinedPeriodInDays":10},"AutomaticActions":{"InstallOSUpdates":"Always"},"AllowStandardUserOSUpdates":true}`))
	if err != nil || policy.Kind != PolicySettings || policy.Settings == nil {
		t.Fatalf("settings not parsed: %+v %v", policy, err)
	}
	s := policy.Settings
	if s.Notifications != "suppressed" || s.DelayDays == nil || *s.DelayDays != 10 || s.AutomaticActions.InstallOSUpdates == nil || *s.AutomaticActions.InstallOSUpdates != "Always" || s.AllowStandardUserOSUpdates == nil || !*s.AllowStandardUserOSUpdates {
		t.Fatalf("settings misread: %+v", s)
	}
	on, err := ParsePolicy(SettingsDeclarationType, []byte(`{"Notifications":true,"Deferrals":{"CombinedPeriodInDays":1}}`))
	if err != nil || on.Settings.Notifications != "enabled" || *on.Settings.DelayDays != 1 {
		t.Fatalf("enabled policy misread: %+v %v", on, err)
	}
	unset, err := ParsePolicy(SettingsDeclarationType, []byte(`{}`))
	if err != nil || unset.Settings.Notifications != "unspecified" || unset.Settings.DelayDays != nil {
		t.Fatalf("absent keys must stay unspecified, not default-valued: %+v %v", unset, err)
	}
	onlyMajor, err := ParsePolicy(SettingsDeclarationType, []byte(`{"Deferrals":{"MajorPeriodInDays":7}}`))
	if err != nil || onlyMajor.Settings.DelayDays != nil || onlyMajor.Settings.Deferrals.Major == nil || *onlyMajor.Settings.Deferrals.Major != 7 {
		t.Fatalf("non-combined deferral must not be presented as the combined delay: %+v %v", onlyMajor, err)
	}
	if _, err = ParsePolicy(SettingsDeclarationType, []byte(`{"Deferrals":{"CombinedPeriodInDays":-1}}`)); err == nil {
		t.Fatal("negative deferral accepted")
	}
}
func TestParsePolicyRefusesOtherDeclarationTypes(t *testing.T) {
	if _, err := ParsePolicy("com.apple.configuration.passcode.settings", []byte(`{}`)); err == nil {
		t.Fatal("non-update declaration parsed as a policy")
	}
}
func TestDeadlineExtensionIsSameTargetAndLater(t *testing.T) {
	base := EnforcementPolicy{TargetOSVersion: "27.1", TargetLocalDateTime: "2026-12-01T18:00:00", DeadlineBasis: "device-local"}
	with := func(version, deadline string) EnforcementPolicy {
		p := base
		p.TargetOSVersion, p.TargetLocalDateTime = version, deadline
		return p
	}
	for _, test := range []struct {
		name string
		next EnforcementPolicy
		want bool
	}{
		{"later deadline same target", with("27.1", "2026-12-01T18:00:01"), true},
		{"later by a day", with("27.1", "2026-12-02T09:00:00"), true},
		{"same value", with("27.1", "2026-12-01T18:00:00"), false},
		{"earlier deadline", with("27.1", "2026-11-30T18:00:00"), false},
		{"equivalent version spelling extends", with("27.1.0", "2026-12-05T00:00:00"), true},
		{"different target is a retarget", with("27.2", "2027-01-05T00:00:00"), false},
	} {
		if got := DeadlineExtends(base, test.next); got != test.want {
			t.Fatalf("%s: got %v want %v", test.name, got, test.want)
		}
	}
}
