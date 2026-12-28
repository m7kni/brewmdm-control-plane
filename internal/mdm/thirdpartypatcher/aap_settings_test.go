package thirdpartypatcher

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

func chosen[T any](value T) *T { return &value }

// The keys, types and meanings are App Auto-Patch 4.1.0's own:
// https://appautopatch.app/reference/preferences/ . DeferralTimerMenu is a
// comma-separated string of minutes. DeadlineDaysHard has no effect in the
// default one-day cycle, so DaysUntilReset goes with it.
func TestAppAutoPatchSettingsWriteTheDocumentedKeys(t *testing.T) {
	t.Parallel()
	limits, err := LoadLimits()
	if err != nil {
		t.Fatal(err)
	}
	content := func(profile Profile, err error) map[string]any {
		t.Helper()
		preferences, _ := appAutoPatchPayloads(t, profile, err)
		return preferences
	}
	bare := content(renderAppAutoPatchProfile(true, AppAutoPatchSettings{}, true, limits))
	for name, tc := range map[string]struct {
		settings AppAutoPatchSettings
		want     map[string]any
	}{
		"nothing chosen":          {AppAutoPatchSettings{}, map[string]any{}},
		"deferral under default":  {AppAutoPatchSettings{DeferralMinutes: chosen(30)}, map[string]any{"DeferralTimerMenu": "30", "DeferralTimerDefault": uint64(30)}},
		"deferral at default":     {AppAutoPatchSettings{DeferralMinutes: chosen(60)}, map[string]any{"DeferralTimerMenu": "60", "DeferralTimerDefault": uint64(60)}},
		"deferral inside menu":    {AppAutoPatchSettings{DeferralMinutes: chosen(180)}, map[string]any{"DeferralTimerMenu": "60,120,180", "DeferralTimerDefault": uint64(60)}},
		"deferral beyond menu":    {AppAutoPatchSettings{DeferralMinutes: chosen(1440)}, map[string]any{"DeferralTimerMenu": "60,120,240,1440", "DeferralTimerDefault": uint64(60)}},
		"deadline":                {AppAutoPatchSettings{DeadlineDays: chosen(3)}, map[string]any{"DeadlineDaysHard": uint64(3), "DaysUntilReset": uint64(7)}},
		"notifications off":       {AppAutoPatchSettings{Notifications: chosen(false)}, map[string]any{"UpdatesAvailableNotificationsEnabled": false, "BackgroundPatchClosedAppsNotifyOnCompletion": false}},
		"notifications forced on": {AppAutoPatchSettings{Notifications: chosen(true)}, map[string]any{"UpdatesAvailableNotificationsEnabled": true, "BackgroundPatchClosedAppsNotifyOnCompletion": true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ignoring := content(renderAppAutoPatchProfile(true, tc.settings, true, limits))
			updating := content(renderAppAutoPatchTitleProfile(true, tc.settings, []string{"example"}, limits))
			delete(updating, "OptionalLabels")
			// Both profiles carry the choices: one replaces the other in place.
			if !reflect.DeepEqual(ignoring, updating) {
				t.Fatalf("the two profiles differ beyond the label: %+v, %+v", ignoring, updating)
			}
			added := map[string]any{}
			for key, value := range ignoring {
				if _, before := bare[key]; !before {
					added[key] = value
				}
			}
			if len(ignoring) != len(bare)+len(added) || !reflect.DeepEqual(added, tc.want) {
				t.Fatalf("added keys = %#v, want %#v", added, tc.want)
			}
		})
	}
}

func TestAppAutoPatchClosedAppsWaitForReviewedTitles(t *testing.T) {
	t.Parallel()
	limits, err := LoadLimits()
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{`{}`, `{"updateWithoutLogin":false}`, `{"updateWithoutLogin":true}`} {
		var settings AppAutoPatchSettings
		if err := json.Unmarshal([]byte(input), &settings); err != nil {
			t.Fatal(err)
		}
		ignoring, err := renderAppAutoPatchProfile(true, settings, true, limits)
		stopped, _ := appAutoPatchPayloads(t, ignoring, err)
		updating, err := renderAppAutoPatchTitleProfile(true, settings, []string{"firefoxpkg"}, limits)
		started, _ := appAutoPatchPayloads(t, updating, err)
		for active, prefs := range map[bool]map[string]any{false: stopped, true: started} {
			if prefs["LockSettings"] != true || !reflect.DeepEqual(prefs["IgnoredLabels"], []any{"*"}) || prefs["RequiredLabels"] != nil ||
				(!active && prefs["OptionalLabels"] != nil) || (active && !reflect.DeepEqual(prefs["OptionalLabels"], []any{"firefoxpkg"})) {
				t.Errorf("%s active=%t: unexpected title permissions: %+v", input, active, prefs)
			}
			scheduler, enabled := prefs["BackgroundPatchClosedAppsScheduler"], prefs["BackgroundPatchClosedAppsEnabled"]
			if input == `{"updateWithoutLogin":true}` {
				if scheduler != "helperDaemon" || enabled != active {
					t.Errorf("active=%t: got scheduler %v, enabled %v, want helperDaemon, %t", active, scheduler, enabled, active)
				}
			} else if scheduler != nil || enabled != nil {
				t.Errorf("%s changed the default scheduler: %v, enabled %v", input, scheduler, enabled)
			}
		}
	}
}

func TestAppAutoPatchSettingsRefuseWhatCannotTakeEffect(t *testing.T) {
	t.Parallel()
	limits, err := LoadLimits()
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{limits: limits}
	for name, tc := range map[string]struct {
		settings AppAutoPatchSettings
		fields   []string
	}{
		"shortest":          {AppAutoPatchSettings{DeferralMinutes: chosen(1), DeadlineDays: chosen(1)}, nil},
		"longest":           {AppAutoPatchSettings{DeferralMinutes: chosen(10080), DeadlineDays: chosen(6)}, nil},
		"no deferral":       {AppAutoPatchSettings{DeferralMinutes: chosen(0)}, []string{"settings.deferralMinutes"}},
		"deferral too long": {AppAutoPatchSettings{DeferralMinutes: chosen(10081)}, []string{"settings.deferralMinutes"}},
		"no days":           {AppAutoPatchSettings{DeadlineDays: chosen(0)}, []string{"settings.deadlineDays"}},
		"past the cycle":    {AppAutoPatchSettings{DeadlineDays: chosen(7)}, []string{"settings.deadlineDays"}},
		"both":              {AppAutoPatchSettings{DeferralMinutes: chosen(-1), DeadlineDays: chosen(-1)}, []string{"settings.deferralMinutes", "settings.deadlineDays"}},
	} {
		preview, err := s.renderReview(AppAutoPatchPreviewInput{Release: AppAutoPatchPreviewRelease, IgnoreExternalDrives: chosen(true), Settings: tc.settings}, nil, nil)
		var refused *IssuesError
		var fields []string
		if errors.As(err, &refused) {
			for _, issue := range refused.Issues {
				fields = append(fields, issue.Field)
			}
		}
		if !reflect.DeepEqual(fields, tc.fields) || (err == nil) != (tc.fields == nil) || err == nil && preview.Settings != tc.settings {
			t.Errorf("%s: refused %q with %v and preview %+v, want %q", name, fields, err, preview.Settings, tc.fields)
		}
	}
}

// Without the lock, App Auto-Patch and its root helper also read what a user
// saved in Settings. A label under Required there is installed and updated even
// while the managed preferences ignore every title.
// See https://appautopatch.app/reference/preferences/#locksettings.
func TestAppAutoPatchDeliveredPreferencesLockLocalSettings(t *testing.T) {
	t.Parallel()
	limits, err := LoadLimits()
	if err != nil {
		t.Fatal(err)
	}
	ignoring, err := renderAppAutoPatchProfile(true, AppAutoPatchSettings{}, true, limits)
	stopped, _ := appAutoPatchPayloads(t, ignoring, err)
	updating, err := renderAppAutoPatchTitleProfile(true, AppAutoPatchSettings{}, []string{"example"}, limits)
	started, _ := appAutoPatchPayloads(t, updating, err)
	for name, preferences := range map[string]map[string]any{"ignore-all": stopped, "title": started} {
		if preferences["LockSettings"] != true {
			t.Errorf("the %s preferences let a user's own settings add titles: LockSettings = %v, want true", name, preferences["LockSettings"])
		}
	}
}
