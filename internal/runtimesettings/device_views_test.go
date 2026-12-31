package runtimesettings

import "testing"

func TestDeviceViewPreferencesTriageRecipe(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name  string
		query string
		valid bool
	}{
		{"full list", "columns=name,lastSeenAt&platform=macos", true},
		{"triage default", "columns=name&view=triage", true},
		{"triage attention", "view=triage&filter=attention&search=Lab+Mac&columns=name,enrolmentMethod", true},
		{"triage all", "view=triage&filter=all", true},
		{"triage stale", "view=triage&filter=stale", true},
		{"triage never seen", "view=triage&filter=never-seen", true},
		{"triage MDM", "view=triage&filter=mdm-only", true},
		{"triage dual channel", "view=triage&filter=agent-and-mdm", true},
		{"filter outside triage", "filter=stale", false},
		{"unknown view", "view=all", false},
		{"unknown triage filter", "view=triage&filter=other", false},
		{"duplicate filter", "view=triage&filter=stale&filter=attention", false},
		{"source depth is visit state", "view=triage&filter=stale&agentPages=2", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			views := []PersonalDeviceView{{Name: "Lab fleet", Query: test.query}}
			if got := validateDeviceViewPreferences(nil, views); got != test.valid {
				t.Fatalf("validate view recipe %q: got %v, want %v", test.query, got, test.valid)
			}
		})
	}
}
