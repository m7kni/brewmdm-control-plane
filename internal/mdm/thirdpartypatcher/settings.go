package thirdpartypatcher

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

//go:embed thirdpartypatcher-limits.v1.json
var limitsJSON []byte

// Limits is the decoded thirdpartypatcher-limits.v1.json: local authoring
// budgets, not Apple or upstream maxima.
type Limits struct {
	FormatVersion      int `json:"formatVersion"`
	Titles             int `json:"titles"`
	LabelBytes         int `json:"labelBytes"`
	TextBytes          int `json:"textBytes"`
	DelayDays          int `json:"delayDays"`
	SettingsBytes      int `json:"settingsBytes"`
	ProfileBytes       int `json:"profileBytes"`
	RevisionItems      int `json:"revisionItems"`
	TargetPreviewItems int `json:"targetPreviewItems"`
	DeferralMinutes    int `json:"deferralMinutes"`
	DeadlineDays       int `json:"deadlineDays"`
}

// LoadLimits decodes the embedded limits strictly.
func LoadLimits() (Limits, error) {
	var limits Limits
	decoder := json.NewDecoder(bytes.NewReader(limitsJSON))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&limits) != nil || decoder.Decode(&struct{}{}) != io.EOF || limits.FormatVersion != 1 {
		return Limits{}, fmt.Errorf("%w: limits", ErrCatalogue)
	}
	for _, bound := range []int{limits.Titles, limits.LabelBytes, limits.TextBytes, limits.DelayDays, limits.SettingsBytes, limits.ProfileBytes, limits.RevisionItems, limits.TargetPreviewItems, limits.DeferralMinutes, limits.DeadlineDays} {
		if bound <= 0 {
			return Limits{}, fmt.Errorf("%w: limits", ErrCatalogue)
		}
	}
	return limits, nil
}

// PresetName is the one named preset.
const PresetName = "patch-selected-titles"

// Manager is who updates a title.
type Manager string

// The managers.
const (
	// ManagedByPatcher titles are updated by Third-Party-Patcher.
	ManagedByPatcher Manager = "patcher"
	// ManagedByOther titles are updated some other way, so the patcher is told to
	// leave them alone.
	ManagedByOther Manager = "other"
)

// Install is what the patcher does with a title it owns.
type Install string

// The install modes.
const (
	// InstallUpdate updates the title where it is installed.
	InstallUpdate Install = "update"
	// InstallRequire also installs it where it is missing.
	InstallRequire Install = "require"
	// InstallOffer also offers it in Available Software.
	InstallOffer Install = "offer"
)

// Title is one selected title, by its label name.
type Title struct {
	Label     string  `json:"label"`
	ManagedBy Manager `json:"managedBy"`
	Install   Install `json:"install"`
	DelayDays *int64  `json:"delayDays"`
}

// OpenWork is what the administrator promises employees about open apps. It is
// checked against the effective settings before anything is published.
type OpenWork string

// The promises.
const (
	OpenWorkPreserve OpenWork = "preserve"
	OpenWorkAsk      OpenWork = "ask"
	OpenWorkClose    OpenWork = "close"
)

// Settings is one revision's editable content. Values holds exactly the
// applicable controls: a bool, an int64 or a string.
type Settings struct {
	Preset   string         `json:"preset"`
	OpenWork OpenWork       `json:"openWork"`
	Titles   []Title        `json:"titles"`
	Values   map[string]any `json:"values"`
	// NotifierProfile delivers the notification settings payload when a setting
	// makes the notifier run.
	NotifierProfile bool `json:"notifierProfile"`
	// AvailableSoftwareAccess grants Available Software its privacy permission.
	AvailableSoftwareAccess bool `json:"availableSoftwareAccess"`
}

// Preset is the named preset on release: no titles, and every control the
// release supports at its reviewed value.
func Preset(release *Release) Settings {
	settings := Settings{Preset: PresetName, OpenWork: OpenWorkPreserve, Titles: []Title{}, Values: map[string]any{}, NotifierProfile: true}
	fillPresets(release, &settings)
	return settings
}

func fillPresets(release *Release, settings *Settings) {
	// A condition can depend on a control that itself has one, so settle.
	for changed := true; changed; {
		changed = false
		for _, control := range Controls(release) {
			if _, found := settings.Values[control.Key]; !found && applies(control, *settings) {
				settings.Values[control.Key] = control.Preset
				changed = true
			}
		}
	}
}

// Severity says whether an issue stops a publication.
type Severity string

// The severities.
const (
	// SeverityInvalid is refused on save.
	SeverityInvalid Severity = "invalid"
	// SeverityBlocking can be saved and stops a publication.
	SeverityBlocking Severity = "blocking"
	// SeverityNote explains an effect before publication.
	SeverityNote Severity = "note"
)

// Issue is one finding about a settings document. Field is a control key, a
// title label or a settings member.
type Issue struct {
	Code     string   `json:"code"`
	Severity Severity `json:"severity"`
	Field    string   `json:"field"`
	Message  string   `json:"message"`
}

func hasSeverity(issues []Issue, severity Severity) bool {
	return slices.ContainsFunc(issues, func(issue Issue) bool { return issue.Severity == severity })
}

// DecodeSettings decodes a settings document strictly. Numbers become int64; a
// fraction, a null or a nested value is refused.
func DecodeSettings(raw []byte, limits Limits) (Settings, error) {
	if len(raw) == 0 || len(raw) > limits.SettingsBytes {
		return Settings{}, fmt.Errorf("%w: size", ErrInvalid)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	var settings Settings
	if decoder.Decode(&settings) != nil || decoder.Decode(&struct{}{}) != io.EOF || settings.Values == nil || settings.Titles == nil {
		return Settings{}, fmt.Errorf("%w: document", ErrInvalid)
	}
	for key, value := range settings.Values {
		switch typed := value.(type) {
		case bool, string:
		case json.Number:
			number, err := strconv.ParseInt(typed.String(), 10, 64)
			if err != nil {
				return Settings{}, fmt.Errorf("%w: %s is not a whole number", ErrInvalid, key)
			}
			settings.Values[key] = number
		default:
			return Settings{}, fmt.Errorf("%w: %s has an unsupported type", ErrInvalid, key)
		}
	}
	return settings, nil
}

func (s Settings) offers() bool {
	return slices.ContainsFunc(s.Titles, func(title Title) bool {
		return title.ManagedBy == ManagedByPatcher && title.Install == InstallOffer
	})
}

func (s Settings) owned() []Title {
	out := make([]Title, 0, len(s.Titles))
	for _, title := range s.Titles {
		if title.ManagedBy == ManagedByPatcher {
			out = append(out, title)
		}
	}
	return out
}

func (s Settings) is(key string, value any) bool { return s.Values[key] == value }

func (s Settings) number(key string) int64 {
	value, _ := s.Values[key].(int64)
	return value
}

func (s Settings) text(key string) string {
	value, _ := s.Values[key].(string)
	return value
}

func applies(control Control, settings Settings) bool {
	for _, condition := range control.When {
		value := settings.Values[condition.Key]
		if condition.Key == offersKey {
			value = settings.offers()
		}
		if (value == condition.Value) == condition.Not {
			return false
		}
	}
	return true
}

// notifierRuns is upstream's own rule for loading PatcherNotifier.
func (s Settings) notifierRuns() bool {
	return s.is("QuietApplyEnabled", true) && s.is("QuietApplyNotifications", true) || s.is("ApplyDialogSize", "notifications")
}

// showsWindows reports whether the install windows can appear at all.
func (s Settings) showsWindows() bool {
	return s.is("SwiftDialogEnabled", true) && !s.is("ApplyDialogSize", "notifications")
}

// canTell reports whether the release can tell an employee about an open app.
func (s Settings) canTell() bool {
	return s.is("ApplyDialogSize", "notifications") || s.is("SwiftDialogEnabled", true)
}

var labelPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]*$`)

// ValidCatalogueLabel excludes both patchers from managing their own installation.
func (limits Limits) ValidCatalogueLabel(label string) bool {
	return len(label) <= limits.LabelBytes && labelPattern.MatchString(label) &&
		label != "thirdpartypatcher" && label != "appautopatch"
}

// Canonicalise checks settings against release and fills every applicable
// control that has no value with its preset. SeverityInvalid issues mean the
// document cannot be saved.
func Canonicalise(release *Release, settings Settings, limits Limits) (Settings, []Issue) {
	var issues []Issue
	invalid := func(code, field, message string) {
		issues = append(issues, Issue{Code: code, Severity: SeverityInvalid, Field: field, Message: message})
	}
	out := settings
	out.Titles = slices.Clone(settings.Titles)
	out.Values = make(map[string]any, len(settings.Values))
	for key, value := range settings.Values {
		out.Values[key] = value
	}
	if out.Preset != PresetName {
		invalid("invalid-value", "preset", "Choose the patch selected titles preset.")
	}
	if out.OpenWork != OpenWorkPreserve && out.OpenWork != OpenWorkAsk && out.OpenWork != OpenWorkClose {
		invalid("invalid-value", "openWork", "Choose what happens to open apps.")
	}
	issues = append(issues, titleIssues(out.Titles, limits)...)
	for _, key := range sortedKeys(out.Values) {
		control, known := controlByKey[key]
		switch {
		case !release.Reads(key):
			if known {
				invalid("unsupported-preference", key, fmt.Sprintf("Release %s does not read %s. Remove it or stay on a release that does.", release.Tag, key))
			} else {
				invalid("unknown-preference", key, key+" is not a setting of this profile.")
			}
		case !known:
			invalid("unknown-preference", key, key+" is not a setting of this profile.")
		default:
			if message := checkValue(control, out.Values[key], limits); message != "" {
				invalid("invalid-value", key, message)
			}
		}
	}
	if len(issues) != 0 {
		return Settings{}, issues
	}
	fillPresets(release, &out)
	for _, key := range sortedKeys(out.Values) {
		if control := controlByKey[key]; !applies(control, out) {
			invalid("not-applicable", key, control.Label+" has no effect here. "+control.WhenUnmet)
		}
	}
	if len(issues) != 0 {
		return Settings{}, issues
	}
	return out, nil
}

func titleIssues(titles []Title, limits Limits) []Issue {
	var issues []Issue
	invalid := func(code, field, message string) {
		issues = append(issues, Issue{Code: code, Severity: SeverityInvalid, Field: field, Message: message})
	}
	if len(titles) > limits.Titles {
		invalid("invalid-value", "titles", fmt.Sprintf("Select at most %d titles.", limits.Titles))
		return issues
	}
	seen := map[string]bool{}
	for _, title := range titles {
		switch {
		case len(title.Label) > limits.LabelBytes || !labelPattern.MatchString(title.Label):
			invalid("invalid-label", title.Label, "A label is lower-case letters, digits, dots, hyphens and underscores, with no wildcard.")
		case title.Label == "thirdpartypatcher":
			invalid("invalid-label", title.Label, "The program never patches itself.")
		case seen[title.Label]:
			invalid("duplicate-title", title.Label, "Each title has one owner.")
		case title.ManagedBy != ManagedByPatcher && title.ManagedBy != ManagedByOther:
			invalid("invalid-value", title.Label, "Choose who updates this title.")
		case title.ManagedBy == ManagedByPatcher && title.Install != InstallUpdate && title.Install != InstallRequire && title.Install != InstallOffer:
			invalid("invalid-value", title.Label, "Choose how this title is installed.")
		case title.ManagedBy == ManagedByOther && (title.Install != "" || title.DelayDays != nil):
			invalid("invalid-value", title.Label, "A title updated another way has no install mode or delay.")
		case title.DelayDays != nil && (*title.DelayDays < 0 || *title.DelayDays > int64(limits.DelayDays)):
			invalid("invalid-value", title.Label, fmt.Sprintf("A delay is 0 to %d days.", limits.DelayDays))
		}
		seen[title.Label] = true
	}
	return issues
}

func checkValue(control Control, value any, limits Limits) string {
	switch control.Kind {
	case KindBoolean:
		if _, ok := value.(bool); !ok {
			return control.Label + " is on or off."
		}
	case KindInteger:
		number, ok := value.(int64)
		if !ok || number < *control.Minimum || number > *control.Maximum {
			return fmt.Sprintf("%s is a whole number from %d to %d.", control.Label, *control.Minimum, *control.Maximum)
		}
	case KindChoice:
		if !slices.ContainsFunc(control.Choices, func(choice Choice) bool { return choice.Value == value }) {
			return control.Label + " is not one of the choices."
		}
	case KindText:
		typed, ok := value.(string)
		if !ok || len(typed) > limits.TextBytes || !validText(control.Format, typed) {
			return control.Label + " is not in the expected form."
		}
	}
	return ""
}

var (
	timePattern   = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	ratePattern   = regexp.MustCompile(`^[1-9][0-9]{0,5}[KMG]$`)
	wordPattern   = regexp.MustCompile(`^[A-Za-z0-9._-]+( [A-Za-z0-9._-]+)*$`)
	colourPattern = regexp.MustCompile(`^(black|blue|gray|green|orange|pink|purple|red|white|yellow|#[0-9A-Fa-f]{6})$`)
	symbolPattern = regexp.MustCompile(`^(SF=)?[a-z0-9]+(\.[a-z0-9]+)*$`)
	pathPattern   = regexp.MustCompile(`^/[A-Za-z0-9 ._/+-]+$`)
)

func validText(format Format, value string) bool {
	if strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if !unicode.IsPrint(character) {
			return false
		}
	}
	if value == "" {
		return format != FormatWordsOnly && format != FormatMinutes && format != FormatColour
	}
	switch format {
	case FormatTime:
		return timePattern.MatchString(value)
	case FormatRate:
		return ratePattern.MatchString(value)
	case FormatMinutes:
		return len(menuMinutes(value)) != 0
	case FormatWords, FormatWordsOnly:
		return wordPattern.MatchString(value)
	case FormatColour:
		return colourPattern.MatchString(value)
	case FormatIcon:
		return symbolPattern.MatchString(value) || validPath(value)
	case FormatPath:
		return validPath(value)
	case FormatEmail:
		address, err := mail.ParseAddress(value)
		return err == nil && address.Address == value
	case FormatLink:
		link, err := url.Parse(value)
		return err == nil && link.Scheme == "https" && link.Host != "" && link.User == nil
	default:
		return true
	}
}

func validPath(value string) bool {
	return pathPattern.MatchString(value) && !strings.Contains(value, "..")
}

// menuMinutes parses the deferral menu: ascending distinct minutes from 5 to one
// week. nil means it is malformed.
func menuMinutes(value string) []int64 {
	var out []int64
	for _, item := range strings.Split(value, ",") {
		minutes, err := strconv.ParseInt(item, 10, 64)
		if err != nil || strconv.FormatInt(minutes, 10) != item || minutes < 5 || minutes > 10080 || len(out) != 0 && minutes <= out[len(out)-1] {
			return nil
		}
		out = append(out, minutes)
	}
	return out
}

func sortedKeys(values map[string]any) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// Review explains what canonical settings do in release before publication: a
// blocking issue is a selected behaviour the release cannot honour.
//
// Each rule was read from the pinned release's source (revision in
// catalogue/1.5.5/release.json): SwiftDialogController.handlePrompt and
// NotificationApplyPresenter.prompt force-quit when the countdown ends;
// processApply skips an open app for notify and defer even past the hard
// deadline; the silent pass never closes an app; PatchSchedule.deadlineReference
// is nil between a month's end and its next patch day.
func Review(release *Release, settings Settings) []Issue {
	issues := []Issue{}
	block := func(code, field, message string) {
		issues = append(issues, Issue{Code: code, Severity: SeverityBlocking, Field: field, Message: message})
	}
	note := func(code, field, message string) {
		issues = append(issues, Issue{Code: code, Severity: SeverityNote, Field: field, Message: message})
	}
	owned := settings.owned()
	if len(owned) == 0 {
		block("no-titles", "titles", "Select at least one title for Third-Party-Patcher to update.")
	}
	labels := map[string]bool{}
	for _, title := range owned {
		labels[title.Label] = true
	}
	suffixes := strings.Fields(settings.text("NonProductionLabelSuffixes"))
	for _, title := range owned {
		if base, found := strings.CutSuffix(title.Label, "pkg"); found && labels[base] {
			block("package-duplicate", title.Label, fmt.Sprintf("%s and %s install the same app, and the program ignores one of them. Keep one.", base, title.Label))
		}
		if settings.is("IgnoreNonProductionLabels", true) {
			for _, suffix := range suffixes {
				if base, found := strings.CutSuffix(title.Label, suffix); found && labels[base] && title.Install != InstallRequire {
					block("variant-ignored", title.Label, fmt.Sprintf("%s is ignored as a variant of %s. Require it, remove it, or stop ignoring variants.", title.Label, base))
					break
				}
			}
		}
	}

	action := settings.text("BlockingProcessAction")
	switch settings.OpenWork {
	case OpenWorkPreserve:
		switch action {
		case "prompt":
			block("open-work-not-preserved", "BlockingProcessAction", fmt.Sprintf("Release %s force-quits the app when its countdown ends with no answer, so open work is not preserved. Wait for the app to be closed, or choose to ask.", release.Tag))
		case "kill":
			block("open-work-not-preserved", "BlockingProcessAction", fmt.Sprintf("Release %s force-quits the app without asking, so open work is not preserved.", release.Tag))
		}
	case OpenWorkAsk:
		if action != "prompt" {
			block("never-asks", "BlockingProcessAction", "These settings never ask the employee to close an app. Choose ask, then close it when the countdown ends.")
		} else if !settings.canTell() {
			block("cannot-ask", "ApplyDialogSize", "With no notifications and no swiftDialog windows, the program cannot ask and skips the app instead.")
		}
	case OpenWorkClose:
		if action != "kill" {
			block("never-closes", "BlockingProcessAction", "These settings do not close an app without asking.")
		}
	}
	if action == "notify" && !settings.canTell() {
		block("cannot-notify", "ApplyDialogSize", "With no notifications and no swiftDialog windows, the program cannot tell the employee and waits silently.")
	}
	if !settings.is("ApplyDialogSize", "notifications") && settings.is("SwiftDialogEnabled", false) {
		block("no-window", "ApplyDialogSize", "An install window needs swiftDialog windows on. Turn them on, or use notifications.")
	}
	if settings.is("SwiftDialogEnabled", true) && !labels["dialog"] {
		note("dialog-not-installed", "SwiftDialogEnabled", "With reviewed labels alone, the program installs swiftDialog only from a managed dialog label. Deliver swiftDialog another way or select that title. Without it, installs run with no window and open apps are skipped, or closed if you chose that.")
	}
	hard := settings.number("DeadlineDaysHard")
	if hard > 0 {
		switch action {
		case "notify", "defer":
			note("deadline-waits-for-app", "DeadlineDaysHard", "The deadline ends deferrals and respect for Focus. It never closes an open app: that update waits until the app is closed.")
		case "prompt":
			note("deadline-closes-locked-app", "DeadlineDaysHard", "Past the deadline the program asks even when the screen is locked, so an app can be closed with nobody there.")
		}
		if menu := menuMinutes(settings.text("DeferralTimerMenu")); settings.showsWindows() && len(menu) != 0 {
			note("deferral-outlasts-deadline", "DeferralTimerMenu", fmt.Sprintf("A deferral already running ends before the deadline takes effect, up to %d minutes later.", menu[len(menu)-1]))
		}
	}
	if focus := settings.number("DeadlineDaysFocus"); hard > 0 && focus > hard {
		note("focus-after-deadline", "DeadlineDaysFocus", "The deadline comes first, so this never takes effect.")
	}
	if settings.is("MonthlyPatchingCadenceEnabled", true) {
		// Days from the latest possible patch day to the end of the shortest
		// month: past the month's end the program has no deadline to measure.
		reachable := 28 - 7*settings.number("PatchingWeekOfMonth")
		for _, key := range []string{"DeadlineDaysHard", "DeadlineDaysFocus"} {
			if days := settings.number(key); days > reachable {
				block("deadline-unreachable", key, fmt.Sprintf("The program counts from the patch day and starts again each month, so %d days is not always reached. Use at most %d, or 0 for none.", days, reachable))
			}
		}
		if start, end := settings.text("PatchingStartTime"), settings.text("PatchingEndTime"); end == "" {
			block("no-end-time", "PatchingEndTime", "The program uses 17:00 when no end time is set. Set one.")
		} else if start != "" && start >= end {
			block("window-empty", "PatchingStartTime", "The earliest time must be before the latest time.")
		}
	}
	if menu := menuMinutes(settings.text("DeferralTimerMenu")); settings.showsWindows() && len(menu) != 0 && !slices.Contains(menu, settings.number("DeferralTimerDefault")) {
		block("default-not-offered", "DeferralTimerDefault", "The default deferral must be one of the deferrals on offer.")
	}
	if maximum := settings.number("UpdateDelayMaxDays"); maximum > 0 {
		if maximum < settings.number("UpdateDelayDays") {
			block("delay-cut-short", "UpdateDelayMaxDays", "The maximum is shorter than the delay, so the delay is never completed.")
		}
		for _, title := range owned {
			if title.DelayDays != nil && *title.DelayDays > maximum {
				block("delay-cut-short", title.Label, "This title's delay is longer than the maximum, so it is never completed.")
			}
		}
	}
	if settings.number("StageIntervalHours") < settings.number("CheckIntervalHours") {
		note("download-before-check", "StageIntervalHours", "Downloads run more often than checks, and find nothing new between checks.")
	}
	if settings.is("IgnoreManagedApps", true) && slices.ContainsFunc(owned, func(title Title) bool { return title.Install == InstallRequire }) {
		note("required-overrides-managed", "IgnoreManagedApps", "A required title is patched even when its own updater is managed. Use update where that updater stays in charge.")
	}

	shown := settings.is("ShowMenuBarApp", true) || settings.offers() || settings.is("SwiftDialogEnabled", true)
	if shown {
		if settings.text("SupportTeamName") == "" {
			block("example-contact", "SupportTeamName", "The release would show an example support team. Set yours.")
		}
		if settings.text("SupportTeamEmail") == "" {
			block("example-contact", "SupportTeamEmail", "The release would show an example support address. Set yours.")
		}
	}
	if settings.offers() && settings.text("CompanyName") == "" {
		block("example-contact", "CompanyName", "Available Software would show an example organisation. Set yours.")
	}
	if settings.notifierRuns() && !settings.NotifierProfile {
		note("notifier-unmanaged", "notifierProfile", "Without the notification profile each employee is asked to allow notifications and can refuse.")
	}
	if settings.AvailableSoftwareAccess && !settings.offers() {
		block("access-not-used", "availableSoftwareAccess", "No title is offered in Available Software, so the permission would be granted for nothing.")
	}
	if settings.offers() && !settings.AvailableSoftwareAccess {
		note("access-not-granted", "availableSoftwareAccess", "macOS asks the employee to allow Available Software to manage other apps.")
	}
	return issues
}
