package thirdpartypatcher

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
)

func title(label string, install Install) Title {
	return Title{Label: label, ManagedBy: ManagedByPatcher, Install: install}
}

func usable(release *Release) Settings {
	settings := Preset(release)
	settings.Titles = []Title{title("firefox", InstallUpdate)}
	return settings
}

func codes(issues []Issue, severity Severity) []string {
	out := []string{}
	for _, issue := range issues {
		if issue.Severity == severity {
			out = append(out, issue.Code+":"+issue.Field)
		}
	}
	slices.Sort(out)
	return out
}

// The preset starts with nothing to patch, keeps open work, and needs no window
// tool or live repository. With one title it can be published as it stands.
func TestPresetPreservesOpenWorkAndStartsWithNoTitles(t *testing.T) {
	release, limits := fixture(t)
	preset, issues := Canonicalise(release, Preset(release), limits)
	if len(issues) != 0 {
		t.Fatalf("preset is invalid: %v", issues)
	}
	if got := codes(Review(release, preset), SeverityBlocking); !slices.Equal(got, []string{"no-titles:titles"}) {
		t.Fatalf("preset blocking issues = %v", got)
	}
	settings, issues := Canonicalise(release, usable(release), limits)
	if len(issues) != 0 {
		t.Fatal(issues)
	}
	review := Review(release, settings)
	if got := codes(review, SeverityBlocking); len(got) != 0 {
		t.Fatalf("one title cannot be published: %v", got)
	}
	if got := codes(review, SeverityNote); !slices.Equal(got, []string{"deadline-waits-for-app:DeadlineDaysHard"}) {
		t.Fatalf("notes = %v", got)
	}
	rendered, err := Render(release, settings, limits)
	if err != nil {
		t.Fatal(err)
	}
	written := map[string]any{}
	for _, property := range rendered.Profiles[0].Properties {
		written[property.Key] = property.Value
	}
	for key, want := range map[string]any{"InstallomatorLabelsDisable": true, "MetadataSyncEnabled": false, "BlockingProcessAction": "notify", "QuietApplyEnabled": true, "ApplyDialogSize": "notifications", "SwiftDialogEnabled": false, "ShowMenuBarApp": false, "IgnoreAppsInHomeFolder": true, "WebhookFeature": "FALSE"} {
		if written[key] != want {
			t.Errorf("%s = %v, want %v", key, written[key], want)
		}
	}
	if !slices.Equal(rendered.ManagedLabels, []string{"firefox"}) {
		t.Errorf("managed labels = %v", rendered.ManagedLabels)
	}
}

func TestCanonicaliseRefusesWrongTypesRangesAndConditions(t *testing.T) {
	release, limits := fixture(t)
	for name, tc := range map[string]struct {
		change func(*Settings)
		want   string
	}{
		"a string where the program reads a number":  {func(s *Settings) { s.Values["ScanIntervalDays"] = "30" }, "invalid-value:ScanIntervalDays"},
		"a number where it reads a string":           {func(s *Settings) { s.Values["BlockingProcessAction"] = int64(1) }, "invalid-value:BlockingProcessAction"},
		"a number where it reads a boolean":          {func(s *Settings) { s.Values["QuietApplyEnabled"] = int64(1) }, "invalid-value:QuietApplyEnabled"},
		"below the range":                            {func(s *Settings) { s.Values["ScanIntervalDays"] = int64(0) }, "invalid-value:ScanIntervalDays"},
		"above the range":                            {func(s *Settings) { s.Values["UpdateDelayDays"] = int64(91) }, "invalid-value:UpdateDelayDays"},
		"a choice upstream has and BrewMDM excludes": {func(s *Settings) { s.Values["BlockingProcessAction"] = "ignore" }, "invalid-value:BlockingProcessAction"},
		"a bad download rate":                        {func(s *Settings) { s.Values["DownloadBandwidthLimit"] = "500 KB" }, "invalid-value:DownloadBandwidthLimit"},
		"a bad colour":                               {func(s *Settings) { s.Values["BrandColorFont"] = "#12345" }, "invalid-value:BrandColorFont"},
		"a line break":                               {func(s *Settings) { s.Values["AppTitle"] = "a\nb" }, "invalid-value:AppTitle"},
		"a fixed value":                              {func(s *Settings) { s.Values["InstallomatorLabelsDisable"] = false }, "unknown-preference:InstallomatorLabelsDisable"},
		"a secret webhook":                           {func(s *Settings) { s.Values["WebhookURLSlack"] = "x" }, "unknown-preference:WebhookURLSlack"},
		"a name upstream never read":                 {func(s *Settings) { s.Values["DeadlineHardCount"] = int64(3) }, "unknown-preference:DeadlineHardCount"},
		"a conditional value with no effect":         {func(s *Settings) { s.Values["PatchingWeekday"] = int64(3) }, "not-applicable:PatchingWeekday"},
		"a window value with windows off":            {func(s *Settings) { s.Values["DialogOnTop"] = true }, "not-applicable:DialogOnTop"},
		"a nested condition":                         {func(s *Settings) { s.Values["ConvertAppsInHomeFolder"] = true }, "not-applicable:ConvertAppsInHomeFolder"},
		"an offer value with no offer":               {func(s *Settings) { s.Values["CompanyName"] = "Example" }, "not-applicable:CompanyName"},
		"a wildcard label":                           {func(s *Settings) { s.Titles = []Title{title("microsoft*", InstallUpdate)} }, "invalid-label:microsoft*"},
		"two labels in one":                          {func(s *Settings) { s.Titles = []Title{title("a b", InstallUpdate)} }, "invalid-label:a b"},
		"the patcher itself":                         {func(s *Settings) { s.Titles = []Title{title("thirdpartypatcher", InstallUpdate)} }, "invalid-label:thirdpartypatcher"},
		"two owners": {func(s *Settings) {
			s.Titles = []Title{title("zoom", InstallUpdate), {Label: "zoom", ManagedBy: ManagedByOther}}
		}, "duplicate-title:zoom"},
		"an install mode with another owner": {func(s *Settings) {
			s.Titles = []Title{{Label: "zoom", ManagedBy: ManagedByOther, Install: InstallRequire}}
		}, "invalid-value:zoom"},
		"an unknown promise": {func(s *Settings) { s.OpenWork = "maybe" }, "invalid-value:openWork"},
		"an unknown preset":  {func(s *Settings) { s.Preset = "everything" }, "invalid-value:preset"},
	} {
		settings := usable(release)
		settings.Values = maps.Clone(settings.Values)
		tc.change(&settings)
		_, issues := Canonicalise(release, settings, limits)
		if got := codes(issues, SeverityInvalid); !slices.Contains(got, tc.want) {
			t.Errorf("%s: issues = %v, want %s", name, got, tc.want)
		}
	}
}

// Turning a feature on fills the controls it makes applicable, including one
// whose own condition only then holds.
func TestCanonicaliseFillsNewlyApplicableControls(t *testing.T) {
	release, limits := fixture(t)
	settings := usable(release)
	settings.Values["SwiftDialogEnabled"] = true
	settings.Values["ApplyDialogSize"] = "large"
	out, issues := Canonicalise(release, settings, limits)
	if len(issues) != 0 {
		t.Fatal(issues)
	}
	if out.Values["UnattendedExitSeconds"] != int64(60) || out.Values["DeferralTimerDefault"] != int64(120) || out.Values["DialogOnTop"] != true {
		t.Fatalf("values = %v", out.Values)
	}
	if _, found := out.Values["AggressivePatchDayDeferral"]; found {
		t.Fatal("a monthly control was filled outside monthly mode")
	}
}

func TestReviewExplainsWhatTheReleaseCannotHonour(t *testing.T) {
	release, limits := fixture(t)
	days := int64(20)
	for name, tc := range map[string]struct {
		change   func(*Settings)
		severity Severity
		want     string
	}{
		"prompt closes the app on timeout": {func(s *Settings) { s.Values["BlockingProcessAction"] = "prompt" }, SeverityBlocking, "open-work-not-preserved:BlockingProcessAction"},
		"kill closes the app":              {func(s *Settings) { s.Values["BlockingProcessAction"] = "kill" }, SeverityBlocking, "open-work-not-preserved:BlockingProcessAction"},
		"ask without prompting":            {func(s *Settings) { s.OpenWork = OpenWorkAsk }, SeverityBlocking, "never-asks:BlockingProcessAction"},
		"close without closing":            {func(s *Settings) { s.OpenWork = OpenWorkClose }, SeverityBlocking, "never-closes:BlockingProcessAction"},
		"ask with nothing to ask with": {func(s *Settings) {
			s.OpenWork, s.Values["BlockingProcessAction"], s.Values["ApplyDialogSize"] = OpenWorkAsk, "prompt", "compact"
		}, SeverityBlocking, "cannot-ask:ApplyDialogSize"},
		"notify with nothing to notify with":    {func(s *Settings) { s.Values["ApplyDialogSize"] = "large" }, SeverityBlocking, "cannot-notify:ApplyDialogSize"},
		"a window with windows off":             {func(s *Settings) { s.Values["ApplyDialogSize"] = "large" }, SeverityBlocking, "no-window:ApplyDialogSize"},
		"the deadline never closes an open app": {func(*Settings) {}, SeverityNote, "deadline-waits-for-app:DeadlineDaysHard"},
		"the deadline asks a locked screen":     {func(s *Settings) { s.OpenWork, s.Values["BlockingProcessAction"] = OpenWorkAsk, "prompt" }, SeverityNote, "deadline-closes-locked-app:DeadlineDaysHard"},
		"a deferral outlasts the deadline":      {func(s *Settings) { s.Values["SwiftDialogEnabled"], s.Values["ApplyDialogSize"] = true, "large" }, SeverityNote, "deferral-outlasts-deadline:DeferralTimerMenu"},
		"windows need swiftDialog":              {func(s *Settings) { s.Values["SwiftDialogEnabled"] = true }, SeverityNote, "dialog-not-installed:SwiftDialogEnabled"},
		"windows need a contact":                {func(s *Settings) { s.Values["SwiftDialogEnabled"] = true }, SeverityBlocking, "example-contact:SupportTeamEmail"},
		"a monthly deadline past the month": {func(s *Settings) {
			s.Values["MonthlyPatchingCadenceEnabled"], s.Values["DeadlineDaysHard"] = true, int64(15)
		}, SeverityBlocking, "deadline-unreachable:DeadlineDaysHard"},
		"a monthly Focus deadline": {func(s *Settings) {
			s.Values["MonthlyPatchingCadenceEnabled"], s.Values["PatchingWeekOfMonth"], s.Values["DeadlineDaysHard"] = true, int64(4), int64(0)
		}, SeverityBlocking, "deadline-unreachable:DeadlineDaysFocus"},
		"an empty window": {func(s *Settings) {
			s.Values["MonthlyPatchingCadenceEnabled"], s.Values["PatchingStartTime"] = true, "18:00"
		}, SeverityBlocking, "window-empty:PatchingStartTime"},
		"no end time": {func(s *Settings) { s.Values["MonthlyPatchingCadenceEnabled"], s.Values["PatchingEndTime"] = true, "" }, SeverityBlocking, "no-end-time:PatchingEndTime"},
		"a default that is not offered": {func(s *Settings) {
			s.Values["SwiftDialogEnabled"], s.Values["ApplyDialogSize"], s.Values["DeferralTimerDefault"] = true, "large", int64(90)
		}, SeverityBlocking, "default-not-offered:DeferralTimerDefault"},
		"a delay longer than its maximum":       {func(s *Settings) { s.Values["UpdateDelayDays"], s.Values["UpdateDelayMaxDays"] = int64(14), int64(7) }, SeverityBlocking, "delay-cut-short:UpdateDelayMaxDays"},
		"a title delay longer than the maximum": {func(s *Settings) { s.Titles[0].DelayDays, s.Values["UpdateDelayMaxDays"] = &days, int64(7) }, SeverityBlocking, "delay-cut-short:firefox"},
		"both labels of one app":                {func(s *Settings) { s.Titles = append(s.Titles, title("firefoxpkg", InstallUpdate)) }, SeverityBlocking, "package-duplicate:firefoxpkg"},
		"a variant that is ignored":             {func(s *Settings) { s.Titles = append(s.Titles, title("firefoxbeta", InstallUpdate)) }, SeverityBlocking, "variant-ignored:firefoxbeta"},
		"a required title beats its updater":    {func(s *Settings) { s.Titles[0].Install = InstallRequire }, SeverityNote, "required-overrides-managed:IgnoreManagedApps"},
		"an example organisation":               {func(s *Settings) { s.Titles[0].Install = InstallOffer }, SeverityBlocking, "example-contact:CompanyName"},
		"access for nothing":                    {func(s *Settings) { s.AvailableSoftwareAccess = true }, SeverityBlocking, "access-not-used:availableSoftwareAccess"},
		"notifications employees can refuse":    {func(s *Settings) { s.NotifierProfile = false }, SeverityNote, "notifier-unmanaged:notifierProfile"},
		"downloads outrun checks":               {func(s *Settings) { s.Values["StageIntervalHours"] = int64(1) }, SeverityNote, "download-before-check:StageIntervalHours"},
		"a Focus deadline that never matters":   {func(s *Settings) { s.Values["DeadlineDaysFocus"] = int64(11) }, SeverityNote, "focus-after-deadline:DeadlineDaysFocus"},
	} {
		settings := usable(release)
		tc.change(&settings)
		canonical, issues := Canonicalise(release, settings, limits)
		if len(issues) != 0 {
			t.Errorf("%s: cannot be saved: %v", name, issues)
			continue
		}
		if got := codes(Review(release, canonical), tc.severity); !slices.Contains(got, tc.want) {
			t.Errorf("%s: issues = %v, want %s", name, got, tc.want)
		}
	}
	// The reachable monthly bound itself is accepted.
	settings := usable(release)
	settings.Values["MonthlyPatchingCadenceEnabled"], settings.Values["DeadlineDaysHard"] = true, int64(14)
	canonical, _ := Canonicalise(release, settings, limits)
	if got := codes(Review(release, canonical), SeverityBlocking); len(got) != 0 {
		t.Errorf("a reachable monthly deadline is blocked: %v", got)
	}
}

func TestDecodeSettingsIsStrict(t *testing.T) {
	release, limits := fixture(t)
	raw, err := json.Marshal(usable(release))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeSettings(raw, limits)
	if err != nil {
		t.Fatal(err)
	}
	if again, issues := Canonicalise(release, decoded, limits); len(issues) != 0 || !maps.Equal(again.Values, usable(release).Values) {
		t.Fatalf("a saved document does not reopen as it was: %v", issues)
	}
	for name, change := range map[string][2]string{
		"an unknown member": {`"preset":`, `"extra":1,"preset":`},
		"a fraction":        {`"ScanIntervalDays":30`, `"ScanIntervalDays":30.5`},
		"a null":            {`"ScanIntervalDays":30`, `"ScanIntervalDays":null`},
		"a list":            {`"ScanIntervalDays":30`, `"ScanIntervalDays":[30]`},
		"trailing content":  {`{"preset"`, `{} {"preset"`},
	} {
		altered := strings.Replace(string(raw), change[0], change[1], 1)
		if altered == string(raw) {
			t.Fatalf("%s: the change did not apply", name)
		}
		if _, err := DecodeSettings([]byte(altered), limits); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := DecodeSettings([]byte(strings.Repeat(" ", limits.SettingsBytes)+string(raw)), limits); err == nil {
		t.Error("an oversized document was accepted")
	}
}

func TestCatalogueLabelRequiresAConcreteExternalTitle(t *testing.T) {
	limits := Limits{LabelBytes: 20}
	for _, label := range []string{"0", "sample-tool_1.app", strings.Repeat("z", 20)} {
		if !limits.ValidCatalogueLabel(label) {
			t.Errorf("refused catalogue label %q", label)
		}
	}
	for _, label := range []string{"", ".sample", "ALL", "*", "tool/name", "tool ", "thirdpartypatcher", "appautopatch", strings.Repeat("z", 21)} {
		if limits.ValidCatalogueLabel(label) {
			t.Errorf("accepted catalogue label %q", label)
		}
	}
}
