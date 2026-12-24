package thirdpartypatcher

// Kind is the editor a control needs.
type Kind string

// The control kinds.
const (
	KindBoolean Kind = "boolean"
	KindInteger Kind = "integer"
	KindChoice  Kind = "choice"
	KindText    Kind = "text"
)

// Group is one task an administrator edits together.
type Group struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// Groups are the control groups in the order the console shows them. Titles and
// the open-app promise are edited above the first of them.
var Groups = []Group{
	{"open-apps", "Apps that are open"},
	{"schedule", "Scan, check, download and install times"},
	{"delays", "Download and update delays"},
	{"deadlines", "Deadlines and deferrals"},
	{"notifications", "Notifications and dialogs"},
	{"components", "Menu bar and Available Software"},
	{"support", "Support contact and branding"},
	{"discovery", "App discovery"},
	{"logging", "Logging"},
}

// Choice is one value of a choice control. Value is a string or an int64,
// whichever type upstream reads.
type Choice struct {
	Value any    `json:"value"`
	Label string `json:"label"`
}

// Condition is one thing that must hold for a control to have an effect. Key is
// another control, or offersKey when a title must be offered in Available
// Software. Not inverts the comparison.
type Condition struct {
	Key   string `json:"key"`
	Value any    `json:"value"`
	Not   bool   `json:"not"`
}

// offersKey is the condition that at least one title is offered to employees.
const offersKey = "@offers"

// Control edits one upstream preference. Preset is the value the named preset
// fills in. An empty text value omits the preference.
type Control struct {
	Key       string      `json:"key"`
	Group     string      `json:"group"`
	Label     string      `json:"label"`
	Help      string      `json:"help"`
	Kind      Kind        `json:"kind"`
	Minimum   *int64      `json:"minimum"`
	Maximum   *int64      `json:"maximum"`
	Unit      string      `json:"unit"`
	Choices   []Choice    `json:"choices"`
	Format    Format      `json:"format"`
	Preset    any         `json:"preset"`
	When      []Condition `json:"when"`
	WhenUnmet string      `json:"whenUnmet"`
}

// Format is the syntax a text control accepts.
type Format string

// The text formats.
const (
	FormatNone      Format = ""
	FormatLine      Format = "line"
	FormatTime      Format = "time"
	FormatRate      Format = "rate"
	FormatMinutes   Format = "minutes"
	FormatWords     Format = "words"
	FormatColour    Format = "colour"
	FormatIcon      Format = "icon"
	FormatPath      Format = "path"
	FormatEmail     Format = "email"
	FormatLink      Format = "link"
	FormatWordsOnly Format = "required-words"
)

// Mapping is how one upstream name is treated. Every name in a release has
// exactly one: a control, a value the titles derive, a fixed preset value or an
// exclusion with its reason.
type Mapping struct {
	Disposition Disposition `json:"disposition"`
	// Value is the fixed value; nil otherwise.
	Value  any    `json:"value"`
	Reason string `json:"reason"`
}

// Disposition is the closed set of treatments.
type Disposition string

// The dispositions.
const (
	DispositionControl  Disposition = "control"
	DispositionTitles   Disposition = "titles"
	DispositionFixed    Disposition = "fixed"
	DispositionExcluded Disposition = "excluded"
)

func count(value int64) *int64 { return &value }

func integer(key, group, label, help, unit string, minimum, maximum, preset int64) Control {
	return Control{Key: key, Group: group, Label: label, Help: help, Kind: KindInteger, Unit: unit, Minimum: count(minimum), Maximum: count(maximum), Preset: preset}
}

func boolean(key, group, label, help string, preset bool) Control {
	return Control{Key: key, Group: group, Label: label, Help: help, Kind: KindBoolean, Preset: preset}
}

func text(key, group, label, help string, format Format, preset string) Control {
	return Control{Key: key, Group: group, Label: label, Help: help, Kind: KindText, Format: format, Preset: preset}
}

func choice(key, group, label, help string, preset any, choices ...Choice) Control {
	return Control{Key: key, Group: group, Label: label, Help: help, Kind: KindChoice, Choices: choices, Preset: preset}
}

func (c Control) when(unmet string, conditions ...Condition) Control {
	c.When, c.WhenUnmet = conditions, unmet
	return c
}

func is(key string, value any) Condition    { return Condition{Key: key, Value: value} }
func isNot(key string, value any) Condition { return Condition{Key: key, Value: value, Not: true} }

const (
	needsMonthly   = "Only a monthly patch day uses it."
	needsDialogs   = "Only swiftDialog windows use it."
	needsPrompt    = "Only the window that asks before installing uses it, and notifications replace that window."
	needsMenu      = "Only the menu bar app uses it."
	needsOffers    = "Only Available Software uses it, and no title is offered there."
	needsFocus     = "Only used while Focus is respected."
	needsQuiet     = "Only the silent install pass uses it."
	screenPosition = "Where the window opens."
)

var positions = []Choice{
	{"topleft", "Top left"}, {"top", "Top"}, {"topright", "Top right"},
	{"left", "Left"}, {"center", "Centre"}, {"right", "Right"},
	{"bottomleft", "Bottom left"}, {"bottom", "Bottom"}, {"bottomright", "Bottom right"},
}

// controls are every editable preference. The presets are BrewMDM's reviewed
// defaults, not upstream's: every applicable control is written into the profile
// because upstream's manifest and its program disagree about several defaults.
var controls = []Control{
	choice("BlockingProcessAction", "open-apps", "When an app that needs updating is open", "The release does this each time it installs, including at the deadline.", "notify",
		Choice{"notify", "Tell the employee and wait until it is closed"},
		Choice{"defer", "Wait silently until it is closed"},
		Choice{"prompt", "Ask, then close it when the countdown ends"},
		Choice{"kill", "Close it without asking"}),
	integer("BlockingProcessCountdownSeconds", "open-apps", "Countdown before an open app is closed", "The app is force-quit when the countdown ends.", "seconds", 60, 3600, 300).when("Only asking before closing an app uses it.", is("BlockingProcessAction", "prompt")),
	boolean("QuietApplyEnabled", "open-apps", "Install silently first", "Installs updates for closed apps without asking. This pass skips an open app, never closes it and never counts as a deferral.", true),
	boolean("FocusCheckEnabled", "open-apps", "Respect Focus and presentations", "Waits while the employee has a Focus on or a meeting keeps the display awake.", true),
	text("FocusIgnoredProcesses", "open-apps", "Processes that do not count as a presentation", "Process names separated by spaces, such as a music player.", FormatWords, "").when(needsFocus, is("FocusCheckEnabled", true)),
	integer("DeferralTimerFocus", "open-apps", "Wait when Focus is on", "", "minutes", 10, 1440, 60).when(needsFocus, is("FocusCheckEnabled", true)),

	boolean("InitialScanDelayEnabled", "schedule", "Spread the first scan across the fleet", "", true),
	integer("InitialScanDelayMaxSeconds", "schedule", "Longest first-scan delay", "", "seconds", 60, 604800, 86400).when("Only used when the first scan is spread.", is("InitialScanDelayEnabled", true)),
	integer("ScanIntervalDays", "schedule", "Scan for assigned apps every", "", "days", 1, 365, 30),
	boolean("ScanOnLabelUpdate", "schedule", "Scan when the reviewed labels change", "", true),
	integer("LightScanIntervalHours", "schedule", "Look for newly installed assigned apps every", "", "hours", 1, 720, 24),
	integer("CheckIntervalHours", "schedule", "Check versions every", "", "hours", 1, 720, 12),
	integer("StageIntervalHours", "schedule", "Download updates every", "", "hours", 1, 720, 12),
	integer("ApplyIntervalHours", "schedule", "Install at most every", "", "hours", 1, 168, 4),
	boolean("MonthlyPatchingCadenceEnabled", "schedule", "Install on a monthly patch day", "Installs from that day to the end of the month instead of as soon as updates are ready.", false),
	choice("PatchingWeekday", "schedule", "Patch day", "", int64(3), Choice{int64(1), "Sunday"}, Choice{int64(2), "Monday"}, Choice{int64(3), "Tuesday"}, Choice{int64(4), "Wednesday"}, Choice{int64(5), "Thursday"}, Choice{int64(6), "Friday"}, Choice{int64(7), "Saturday"}).when(needsMonthly, is("MonthlyPatchingCadenceEnabled", true)),
	choice("PatchingWeekOfMonth", "schedule", "Week of the month", "", int64(2), Choice{int64(1), "First"}, Choice{int64(2), "Second"}, Choice{int64(3), "Third"}, Choice{int64(4), "Fourth"}).when(needsMonthly, is("MonthlyPatchingCadenceEnabled", true)),
	text("PatchingStartTime", "schedule", "Earliest install time on the patch day", "24-hour local time. Empty means no earliest time.", FormatTime, "").when(needsMonthly, is("MonthlyPatchingCadenceEnabled", true)),
	text("PatchingEndTime", "schedule", "Latest install time on the patch day", "24-hour local time. The release uses 17:00 when this is empty.", FormatTime, "17:00").when(needsMonthly, is("MonthlyPatchingCadenceEnabled", true)),

	text("DownloadBandwidthLimit", "delays", "Download speed limit", "A number with K, M or G, in bytes per second. Empty means no limit.", FormatRate, ""),
	integer("UpdateDelayDays", "delays", "Wait after a version is released", "A newer release restarts the wait. A title can have its own delay.", "days", 0, 90, 0),
	integer("UpdateDelayMaxDays", "delays", "Longest an app may be held out of date", "0 means no maximum.", "days", 0, 180, 0),
	integer("StageDownloadFailThreshold", "delays", "Failed downloads before a title is set aside", "", "", 1, 50, 3),
	integer("ApplyFailThreshold", "delays", "Failed installs before a version is set aside", "", "", 1, 50, 3),
	boolean("IgnoreUnknownVersionLabels", "delays", "Skip titles whose label reports no version", "", false),
	integer("UnknownVersionCheckIntervalDays", "delays", "Download a title with no reported version every", "", "days", 1, 90, 7).when("Titles with no reported version are skipped.", is("IgnoreUnknownVersionLabels", false)),
	integer("VersionMismatchThrottleDays", "delays", "Wait after a download is not the reported version", "", "days", 1, 90, 7),

	integer("DeadlineDaysHard", "deadlines", "Deadline", "After this many days no further deferral is offered. 0 means no deadline.", "days", 0, 365, 10),
	integer("DeadlineDaysFocus", "deadlines", "Stop respecting Focus after", "0 means Focus is always respected.", "days", 0, 365, 4).when(needsFocus, is("FocusCheckEnabled", true)),
	integer("DeferralCountdownSeconds", "deadlines", "Time to answer the install window", "", "seconds", 30, 3600, 300).when(needsPrompt, is("SwiftDialogEnabled", true), isNot("ApplyDialogSize", "notifications")),
	choice("DeferralAutomaticAction", "deadlines", "When nobody answers", "The manifest names the second value kill; the released program only reads continue.", "defer", Choice{"defer", "Defer"}, Choice{"continue", "Continue to install"}).when(needsPrompt, is("SwiftDialogEnabled", true), isNot("ApplyDialogSize", "notifications")),
	integer("DeferralTimerDefault", "deadlines", "Default deferral", "It must be one of the deferrals on offer.", "minutes", 5, 10080, 120).when(needsPrompt, is("SwiftDialogEnabled", true), isNot("ApplyDialogSize", "notifications")),
	text("DeferralTimerMenu", "deadlines", "Deferrals on offer", "Minutes separated by commas, shortest first.", FormatMinutes, "30,60,120,240,480,1440").when(needsPrompt, is("SwiftDialogEnabled", true), isNot("ApplyDialogSize", "notifications")),
	boolean("AggressivePatchDayDeferral", "deadlines", "Shorten deferrals as the patch day ends", "", true).when("Only the install window on a monthly patch day uses it.", is("MonthlyPatchingCadenceEnabled", true), is("SwiftDialogEnabled", true), isNot("ApplyDialogSize", "notifications")),

	choice("ApplyDialogSize", "notifications", "Show installs as", "", "notifications", Choice{"notifications", "Notifications"}, Choice{"compact", "A small window"}, Choice{"large", "A full window"}),
	boolean("QuietApplyNotifications", "notifications", "Notify after a silent install", "", true).when(needsQuiet, is("QuietApplyEnabled", true)),
	boolean("SwiftDialogEnabled", "notifications", "Use swiftDialog windows", "Windows need swiftDialog on the Mac. Notifications do not.", false),
	boolean("DialogOnTop", "notifications", "Keep windows on top", "", true).when(needsDialogs, is("SwiftDialogEnabled", true)),
	boolean("DialogMoveable", "notifications", "Let people move windows", "", true).when(needsDialogs, is("SwiftDialogEnabled", true)),
	boolean("DialogBlurscreen", "notifications", "Blur the screen behind the install window", "", false).when(needsDialogs, is("SwiftDialogEnabled", true)),
	boolean("DialogHideotherapps", "notifications", "Hide other apps behind the install window", "", false).when(needsDialogs, is("SwiftDialogEnabled", true)),
	choice("DialogScreenPosition", "notifications", "Install window position", screenPosition, "center", positions...).when(needsDialogs, is("SwiftDialogEnabled", true)),
	choice("DialogScreenProgressPosition", "notifications", "Progress window position", screenPosition, "bottomright", positions...).when(needsDialogs, is("SwiftDialogEnabled", true)),
	choice("DialogShowWindowButtons", "notifications", "Window buttons", "", "", Choice{"", "None"}, Choice{"close", "Close"}, Choice{"min", "Minimise"}, Choice{"max", "Zoom"}, Choice{"close,min", "Close and minimise"}, Choice{"close,max", "Close and zoom"}, Choice{"min,max", "Minimise and zoom"}, Choice{"close,min,max", "All three"}).when(needsDialogs, is("SwiftDialogEnabled", true)),
	boolean("UnattendedExit", "notifications", "Close the results window by itself", "", true).when(needsDialogs, is("SwiftDialogEnabled", true)),
	integer("UnattendedExitSeconds", "notifications", "Close the results window after", "", "seconds", 10, 3600, 60).when("Only used when the results window closes by itself.", is("SwiftDialogEnabled", true), is("UnattendedExit", true)),
	text("DialogIcon", "notifications", "Window icon", "An absolute path on the Mac, or SF= and a symbol name. Empty uses the built-in icon.", FormatIcon, "").when(needsDialogs, is("SwiftDialogEnabled", true)),
	boolean("UseOverlayIcon", "notifications", "Show an overlay icon", "", true).when(needsDialogs, is("SwiftDialogEnabled", true)),
	text("OverlayIcon", "notifications", "Overlay icon", "An absolute path on the Mac. Empty lets the program choose one.", FormatPath, "").when("Only used when an overlay icon is shown.", is("SwiftDialogEnabled", true), is("UseOverlayIcon", true)),

	boolean("ShowMenuBarApp", "components", "Install the menu bar app", "It shows pending updates and lets the employee run patching.", false),
	text("MenuBarIcon", "components", "Menu bar icon", "An SF Symbol name or an absolute path on the Mac. Empty uses the built-in icon.", FormatIcon, "").when(needsMenu, is("ShowMenuBarApp", true)),
	boolean("ShowActivitySection", "components", "Show last activity in the menu", "", true).when(needsMenu, is("ShowMenuBarApp", true)),
	choice("MenuDeferralCountDisplay", "components", "Deferral count in the menu", "", "combined", Choice{"combined", "One total"}, Choice{"split", "Chosen and automatic"}, Choice{"userOnly", "Chosen only"}).when(needsMenu, is("ShowMenuBarApp", true)),
	boolean("ShowMenuDownloadAction", "components", "Offer Download in the menu", "", true).when(needsMenu, is("ShowMenuBarApp", true)),
	boolean("ShowMenuCheckAction", "components", "Offer Check in the menu", "", true).when(needsMenu, is("ShowMenuBarApp", true)),
	boolean("ShowMenuScanAction", "components", "Offer Full scan in the menu", "", false).when(needsMenu, is("ShowMenuBarApp", true)),
	boolean("ShowScanCheckProgressDialog", "components", "Show progress for a scan run from the menu", "", true).when("Only the menu bar app with swiftDialog windows uses it.", is("ShowMenuBarApp", true), is("SwiftDialogEnabled", true)),
	boolean("ShowHelpButton", "components", "Show the support contact button", "Used by the menu bar app and Available Software.", true),
	text("CompanyName", "components", "Organisation name in Available Software", "The release shows an example name when this is empty.", FormatLine, "").when(needsOffers, is(offersKey, true)),
	text("CustomAppIconPath", "components", "Available Software icon", "An absolute path on the Mac.", FormatPath, "").when(needsOffers, is(offersKey, true)),
	boolean("AddToDockOnSelfServiceInstall", "components", "Add installed apps to the Dock", "", false).when(needsOffers, is(offersKey, true)),

	text("AppTitle", "support", "Name shown to employees", "", FormatLine, "Third Party Patcher"),
	text("SupportTeamName", "support", "Support team", "The release shows an example name when this is empty.", FormatLine, ""),
	text("SupportTeamEmail", "support", "Support email", "The release shows an example address when this is empty and cannot hide it.", FormatEmail, ""),
	text("SupportTeamPhone", "support", "Support phone", "", FormatLine, ""),
	text("SupportTeamWebsite", "support", "Support website", "", FormatLink, ""),
	text("BrandColorFont", "support", "Text colour", "An Apple colour name or a hex value.", FormatColour, "white"),
	text("BrandColorBackground", "support", "Background colour", "An Apple colour name or a hex value.", FormatColour, "blue"),

	boolean("IgnoreManagedApps", "discovery", "Leave apps alone when their own updater is managed", "Covers Microsoft 365, Microsoft Edge, Google Chrome and Google Drive.", true),
	boolean("IgnoreNonProductionLabels", "discovery", "Ignore beta and developer variants", "", true),
	text("NonProductionLabelSuffixes", "discovery", "Variant suffixes", "Separated by spaces.", FormatWordsOnly, "beta canary dev").when("Variants are not ignored.", is("IgnoreNonProductionLabels", true)),
	boolean("PreferPkgLabels", "discovery", "Prefer the package label when a title has two", "", true),
	boolean("IgnoreAppsInHomeFolder", "discovery", "Ignore apps in home folders", "", true),
	boolean("ConvertAppsInHomeFolder", "discovery", "Move apps from home folders to Applications", "", false).when("Apps in home folders are ignored, so the program never moves them.", is("IgnoreAppsInHomeFolder", false)),
	boolean("IgnoreAppsOnExternalVolumes", "discovery", "Ignore apps on external volumes", "", true),

	boolean("LogVerbose", "logging", "Verbose logging", "", false),
	integer("LogRetentionDays", "logging", "Keep logs for", "0 keeps them forever.", "days", 0, 3650, 90),
}

const (
	reasonTitles    = "Set from the selected titles."
	reasonNoCatalog = "Only the upstream label catalogue uses it, and this profile uses reviewed managed labels alone."
	reasonMetadata  = "Only the live icon and description download uses it, which is off. Icons placed with the reviewed labels are used first."
	reasonWebhook   = "The program's own webhook reports are off. BrewMDM reports patching, and a webhook address is a secret any local user could read from the profile."
	reasonEnvelope  = "Profile identity. BrewMDM allocates it and never copies the sample."
	reasonObsolete  = "Upstream's example still lists it, and no released program reads it."
	reasonLayout    = "The manifest's editor layout names it, with no definition and no program that reads it."
)

// fixedValues are preset values an administrator cannot change.
var fixedValues = map[string]Mapping{
	"InstallomatorLabelsDisable": {Value: true, Reason: "Only reviewed managed labels run. The upstream label catalogue is code fetched live and run as root."},
	"MetadataSyncEnabled":        {Value: false, Reason: "Icons and descriptions would come from a live repository nobody reviewed."},
	"WebhookFeature":             {Value: "FALSE", Reason: reasonWebhook},
	"WebhookSelfServiceFeature":  {Value: "FALSE", Reason: reasonWebhook},
}

var titleKeys = []string{"RequiredLabels", "OptionalLabels", "IgnoredLabels", "UpdateDelayOverrides"}

// exclusions are the names never written, each with its reason.
var exclusions = map[string]string{
	"InstallomatorUpdateDisable":         reasonNoCatalog,
	"InstallomatorGitHubAccount":         reasonNoCatalog,
	"InstallomatorGitHubRepo":            reasonNoCatalog,
	"InstallomatorGitHubBranch":          reasonNoCatalog,
	"InstallomatorGitHubMetadataAccount": reasonMetadata,
	"InstallomatorGitHubMetadataRepo":    reasonMetadata,
	"InstallomatorGitHubMetadataBranch":  reasonMetadata,
	"MetadataSyncIntervalDays":           reasonMetadata,
	"WebhookURLTeams":                    reasonWebhook,
	"WebhookURLSlack":                    reasonWebhook,
	"WebhookAttributes":                  reasonWebhook,
	"WebhookSchedule":                    reasonWebhook,
	"WebhookScheduleWeekday":             reasonWebhook,
	"WebhookScheduleMonthDay":            reasonWebhook,
	"WebhookScheduleHour":                reasonWebhook,
	"WebhookStageFailureThreshold":       reasonWebhook,

	"PayloadDescription":     reasonEnvelope,
	"PayloadDisplayName":     reasonEnvelope,
	"PayloadIdentifier":      reasonEnvelope,
	"PayloadOrganization":    reasonEnvelope,
	"PayloadType":            reasonEnvelope,
	"PayloadUUID":            reasonEnvelope,
	"PayloadVersion":         reasonEnvelope,
	"PFC_SegmentedControl_0": "The manifest's editor layout, not a preference.",

	"DaysUntilReset":              reasonObsolete,
	"DeadlineCountFocus":          reasonObsolete,
	"DeadlineHardCount":           reasonObsolete,
	"DeferralNextLaunchMinutes":   reasonObsolete,
	"DeferralTimerError":          reasonObsolete,
	"DialogTimeoutDeferral":       reasonObsolete,
	"DialogTimeoutDeferralAction": reasonObsolete,
	"InteractiveMode":             reasonObsolete,
	"PatchWeekStartDay":           reasonObsolete,
	"RemoveInstallomatorPath":     reasonObsolete,
	"VerboseMode":                 reasonObsolete,
	"WorkflowDisableAppDiscovery": reasonObsolete,

	"BannerHeight":                       reasonLayout,
	"BannerImage":                        reasonLayout,
	"BannerTitle":                        reasonLayout,
	"DialogQuitHandlingDiscoveryStaging": reasonLayout,
	"DialogTimeoutConfirmInstall":        reasonLayout,
	"ShowNotificationsAll":               reasonLayout,
	"ShowNotificationsAppsQueued":        reasonLayout,
	"ShowNotificationsSilentAndQueued":   reasonLayout,
	"ShowNotificationsSilentUpdated":     reasonLayout,
	"StaleProcessTimeoutSeconds":         reasonLayout,
}

// MapKey is how one upstream name is treated; false when nothing has decided.
func MapKey(name string) (Mapping, bool) {
	if _, found := controlByKey[name]; found {
		return Mapping{Disposition: DispositionControl}, true
	}
	if fixed, found := fixedValues[name]; found {
		fixed.Disposition = DispositionFixed
		return fixed, true
	}
	for _, key := range titleKeys {
		if key == name {
			return Mapping{Disposition: DispositionTitles, Reason: reasonTitles}, true
		}
	}
	if reason, found := exclusions[name]; found {
		return Mapping{Disposition: DispositionExcluded, Reason: reason}, true
	}
	return Mapping{}, false
}

var controlByKey = func() map[string]Control {
	out := make(map[string]Control, len(controls))
	for _, control := range controls {
		out[control.Key] = control
	}
	return out
}()

// Controls returns the controls a release supports, in editing order.
func Controls(release *Release) []Control {
	out := make([]Control, 0, len(controls))
	for _, control := range controls {
		if release.Reads(control.Key) {
			out = append(out, control)
		}
	}
	return out
}
