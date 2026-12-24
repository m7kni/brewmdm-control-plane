package runtimesettings

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-protocol/go/appobservation"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	maintenancelimits "github.com/m7kni/brewmdm-protocol/go/maintenance"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pssopolicy"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/signingendpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

// Shipped is the registry the server composes. Each definition below names the
// handler that reads it.
var Shipped = NewRegistry()

// Groups, in the order the console shows them.
const (
	groupVulnerabilities = "vulnerabilities"
	groupADE             = "automated-device-enrolment"
	groupEnrolment       = "mdm-enrolment"
	groupLostMode        = "lost-mode"
	groupFileVault       = "filevault"
	groupNotifications   = "notifications"
	groupPackages        = "signed-packages"
	groupHomebrew        = "homebrew"
	groupAuditStream     = "audit-stream"
	groupSessions        = "sessions"
	groupInventory       = "device-inventory"
	groupCompliance      = "device-compliance"
	groupOrganisation    = "organisation"
	groupMaintenance     = "database-maintenance"
	groupAPITokens       = "api-tokens"
	groupManagementApp   = "management-app"
	groupNodes           = "control-plane-nodes"

	groupConfigurationGit = "configuration-git"
)

// AdvisoryProvidersEnabled is the one switch with a wider effect: the daily
// advisory refresh sends package names and versions from the fleet to public
// vulnerability services. Read by the advisory provider before every query
// (internal/advisory.SwitchedProvider). It replaces
// BREWMDM_ADVISORY_PROVIDER_ENABLED and ships on.
var AdvisoryProvidersEnabled = Boolean(Shipped, Metadata{
	Key:         "advisory.providersEnabled",
	Group:       groupVulnerabilities,
	GroupLabel:  "Vulnerabilities",
	Label:       "Look up vulnerability advisories",
	Description: "Checks the packages installed across the fleet against public vulnerability services (OSV, the NVD, EPSS and the known exploited vulnerabilities list) once a day.",
	Effect:      "Package names and versions from your fleet are sent to those public services. Turned off, the server contacts none of them and vulnerability findings stop updating.",
	Scope:       "Whole fleet",
	Applies:     "At the next vulnerability lookup.",
}, true)

// AppAutoPatchRolloutOptIn is the instance opt-in required before a scoped
// rollout may deliver App Auto-Patch. It is not a device assignment.
var AppAutoPatchRolloutOptIn = Boolean(Shipped, Metadata{
	Key:         "mdm.appAutoPatch.rolloutOptIn",
	Group:       groupPackages,
	GroupLabel:  "Signed packages",
	Label:       "Allow App Auto-Patch rollout",
	Description: "Let BrewMDM send App Auto-Patch to the Macs assigned to it, where it updates the title chosen in the assignment.",
	Effect:      "Turning this on assigns no Mac, but Macs that are already assigned start to receive App Auto-Patch. Turning it off has the effect of withdrawing every assignment: Macs go back to ignoring every title and lose the preferences. App Auto-Patch itself stays until someone removes it from the Mac.",
	Scope:       "Macs covered by an App Auto-Patch assignment",
	Applies:     "Each Mac follows the next time BrewMDM checks its assignment.",
}, false)

// AllowLocalHomebrewWrites controls the additional fleet restriction on local
// Homebrew changes forwarded through the Mac agent. Package policy still applies.
var AllowLocalHomebrewWrites = Boolean(Shipped, Metadata{
	Key:         "homebrew.allowLocalWrites",
	Group:       groupHomebrew,
	GroupLabel:  "Homebrew",
	Label:       "Allow local Homebrew changes",
	Description: "Allow people to make local Homebrew changes through BrewMDM, subject to package policy. This does not change read-only commands or scheduled or remote work.",
	Effect:      "Turning this off blocks new forwarded local Homebrew writes on supported Macs. Older agents are not affected.",
	Scope:       "All Macs with a supporting agent, including Macs with group or device package policies",
	Applies:     "After the Mac receives and applies the signed policy. Offline Macs keep their last applied policy until then. Saving this setting does not confirm that any Mac has applied it.",
}, true)

// ReadAllowLocalHomebrewWrites reads the configured value without falling back
// on invalid stored data: an unreadable deny cannot be treated as permission.
func ReadAllowLocalHomebrewWrites(ctx context.Context, source Source) (bool, error) {
	if source == nil {
		return false, ErrUnavailable
	}
	raw, found, err := source.Lookup(ctx, AllowLocalHomebrewWrites.Key())
	if err != nil {
		return false, ErrUnavailable
	}
	if !found {
		return AllowLocalHomebrewWrites.Default(), nil
	}
	canonical, err := AllowLocalHomebrewWrites.Definition().Canonical(raw)
	if err != nil {
		return false, ErrUnavailable
	}
	return string(canonical) == "true", nil
}

// Remediation deadlines: how many days after a vulnerability finding is first
// detected on a device it must be fixed, per severity. One Owner setting per
// severity, shared by every reader that judges a finding overdue: the
// patch-compliance report, its scheduled digest and exports, the overdue
// notification (internal/advisory.ReadRemediationDeadlines) and the device
// compliance verdict. The shipped values follow the common severity ladder:
// 15 and 30 days for critical and high (the US federal remediation directive),
// 90 and 180 days for medium and low.
var (
	RemediationDaysCritical = remediationDays("critical", "Critical", 15)
	RemediationDaysHigh     = remediationDays("high", "High", 30)
	RemediationDaysMedium   = remediationDays("medium", "Medium", 90)
	RemediationDaysLow      = remediationDays("low", "Low", 180)
)

// MaximumRemediationDays bounds a remediation deadline to one year.
const MaximumRemediationDays = 365

func remediationDays(severity, label string, fallback int64) Setting[int64] {
	return Integer(Shipped, Metadata{
		Key:         "vulnerabilities.remediationDays." + severity,
		Group:       groupVulnerabilities,
		GroupLabel:  "Vulnerabilities",
		Label:       label + " findings: days to fix",
		Description: "How many days after a " + severity + " vulnerability is first detected on a Mac it must be fixed. A finding still open after this many days is overdue in the patch compliance report, its scheduled digests and exports, and the overdue notification.",
		Scope:       "Whole fleet",
		Applies:     "The next time a report or an overdue check reads it.",
	}, "", 1, MaximumRemediationDays, fallback)
}

// RemediationDeadlines is the effective deadline in days for each graded
// severity. Findings without a recognised severity have no deadline.
type RemediationDeadlines struct {
	Critical, High, Medium, Low int64
}

// ReadRemediationDeadlines reads the four deadline settings. A source that
// cannot answer yields the shipped deadlines: a deadline is a reporting
// threshold, so the safe reading on an unanswered store is the default rather
// than no deadline at all.
func ReadRemediationDeadlines(ctx context.Context, source Source) RemediationDeadlines {
	return RemediationDeadlines{
		Critical: RemediationDaysCritical.GetOrDefault(ctx, source),
		High:     RemediationDaysHigh.GetOrDefault(ctx, source),
		Medium:   RemediationDaysMedium.GetOrDefault(ctx, source),
		Low:      RemediationDaysLow.GetOrDefault(ctx, source),
	}
}

// Days returns the deadline for a graded severity ("critical", "high",
// "medium" or "low"); ok is false for any other value.
func (deadlines RemediationDeadlines) Days(severity string) (int64, bool) {
	switch severity {
	case "critical":
		return deadlines.Critical, true
	case "high":
		return deadlines.High, true
	case "medium":
		return deadlines.Medium, true
	case "low":
		return deadlines.Low, true
	default:
		return 0, false
	}
}

// ADEAutomaticRelease releases an Automated Device Enrolment Mac from Setup
// Assistant once its assigned profiles settle, instead of holding it for an
// Owner. Read by the check-in service at TokenUpdate and by the held-release
// sweeper on each pass. It replaces BREWMDM_MDM_ADE_AUTOMATIC_RELEASE.
var ADEAutomaticRelease = Boolean(Shipped, Metadata{
	Key:         "mdm.ade.automaticRelease",
	Group:       groupADE,
	GroupLabel:  "Automated Device Enrolment",
	Label:       "Release Macs from Setup Assistant automatically",
	Description: "An Automated Device Enrolment Mac leaves Setup Assistant as soon as its assigned configuration profiles are in place. Turned off, each Mac waits at Setup Assistant until someone releases it from its device record.",
	Scope:       "Every Mac in Automated Device Enrolment",
	Applies:     "When a Mac next checks in from Setup Assistant, or at the next sweep of waiting Macs.",
}, true)

// AutomaticDeclarativeEnablement controls first DDM activation on signed MDM polls.
var AutomaticDeclarativeEnablement = Boolean(Shipped, Metadata{
	Key:         "mdm.declarative.automaticEnablement",
	Group:       groupEnrolment,
	GroupLabel:  "MDM enrolment",
	Label:       "Enable declarative management automatically",
	Description: "Enables declarative management on eligible Apple enrolments when they contact the server. The device can then receive assigned declarations and report their status.",
	Effect:      "Enablement cannot be undone on an enrolled channel. Turning this off stops new automatic enablement. It does not change enabled channels or prevent manual enablement.",
	Scope:       "Eligible Apple MDM enrolments",
	Applies:     "At the next device command poll with a known supported OS version.",
}, true)

var adeSyncLimits = mustADESyncLimits()

func mustADESyncLimits() adminapi.ADESyncLimits {
	limits, err := adminapi.ADESyncLimitsV1()
	if err != nil {
		panic(err)
	}
	return limits
}

// ADESyncIntervalSeconds controls how often the server checks for new ADE assignments.
var ADESyncIntervalSeconds = Integer(Shipped, Metadata{
	Key:         "mdm.ade.syncIntervalSeconds",
	Group:       groupADE,
	GroupLabel:  "Automated Device Enrolment",
	Label:       "Device sync interval",
	Description: "How often the server checks Apple for new assignments and other changes since the last sync.",
	Scope:       "The connected Automated Device Enrolment server",
	Applies:     "At the next scheduler check. A sync already running is not interrupted.",
}, UnitSeconds, adeSyncLimits.MinimumCadenceSeconds, adeSyncLimits.MaximumCadenceSeconds, adeSyncLimits.CadenceSeconds)

// ADEFullSyncIntervalDays controls how often the scheduled sync replaces its
// inventory snapshot instead of relying on the incremental feed.
var ADEFullSyncIntervalDays = Integer(Shipped, Metadata{
	Key:         "mdm.ade.fullSyncIntervalDays",
	Group:       groupADE,
	GroupLabel:  "Automated Device Enrolment",
	Label:       "Full device sync interval (days)",
	Description: "At its next scheduled sync after this interval, the server fetches all ADE devices from Apple to recover changes missed by incremental sync.",
	Scope:       "The connected Automated Device Enrolment server",
	Applies:     "At the next scheduled ADE device sync.",
}, "", adeSyncLimits.MinimumFullFetchDays, adeSyncLimits.MaximumFullFetchDays, adeSyncLimits.FullFetchDays)

// ADEMigrationHoldMinutes bounds the destination migration's Setup Assistant
// hold. It is independent of the Apple Business migration deadline.
var ADEMigrationHoldMinutes = Integer(Shipped, Metadata{
	Key:         "mdm.ade.migrationHoldMinutes",
	Group:       groupADE,
	GroupLabel:  "Automated Device Enrolment",
	Label:       "Managed migration hold (minutes)",
	Description: "Wait in Setup Assistant for assigned apps and declarations. The device is released as soon as each assigned app reports installed and managed under its declaration and every other required item is ready. At the limit, release the device and record the migration as incomplete. An incomplete release does not confirm that apps or their data were retained.",
	Scope:       "Devices migrating into this instance through Automated Device Enrolment",
	Applies:     "When the server next checks a migration waiting in Setup Assistant. Releases already queued do not change.",
}, "", 1, 120, 15)

// ADEActivationLock locks each iPhone and iPad to the organisation while it
// waits in Setup Assistant (#4378). Read by the enrolment lock worker before
// each request, by every held release, and by the database when it admits the
// request under this setting's authority.
var ADEActivationLock = Boolean(Shipped, Metadata{
	Key:         "mdm.ade.activationLock",
	Group:       groupADE,
	GroupLabel:  "Automated Device Enrolment",
	Label:       "Lock iPhones and iPads to the organisation at enrolment",
	Description: "Asks Apple for organisation-linked Activation Lock while an iPhone or iPad waits in Setup Assistant, before it is released. BrewMDM creates and keeps the bypass code. Needs the Apple Business connection, and an enrolment profile that waits for the first settings. The device record shows the outcome.",
	Effect:      "Turning this off stops new requests. It does not unlock a device that is already locked. While it is on, a device that Apple Business does not yet list under your service waits in Setup Assistant until the hold limit, then is released without the lock.",
	Scope:       "Every iPhone and iPad in Automated Device Enrolment, managed migrations included. Macs are not affected.",
	Applies:     "To devices waiting in Setup Assistant, within a few seconds. Devices already released are not changed.",
}, false)

// ADEMacOSMinimumVersion is the macOS floor at Automated Device Enrolment.
// Read by the enrolment check and the refusal read on every request. It
// replaces BREWMDM_MDM_ADE_MACOS_MINIMUM_OS_VERSION and may only raise the
// product floor.
var ADEMacOSMinimumVersion = Text(Shipped, Metadata{
	Key:         "mdm.ade.macosMinimumVersion",
	Group:       groupADE,
	GroupLabel:  "Automated Device Enrolment",
	Label:       "Minimum macOS version at enrolment",
	Description: "A Mac running an older macOS is asked to update before Automated Device Enrolment completes. It cannot be lower than " + config.ProductMacOSMinimumOSVersion + ", the oldest version BrewMDM supports. iPhone and iPad enrolment has no minimum.",
	Scope:       "Every Mac in Automated Device Enrolment",
	Applies:     "At the next enrolment attempt. Macs already enrolled are not affected.",
}, 32, validADEMacOSMinimum, config.ProductMacOSMinimumOSVersion)

func validADEMacOSMinimum(value string) bool {
	order, err := updateenforcement.CompareVersions(value, config.ProductMacOSMinimumOSVersion)
	if err != nil || order < 0 {
		return false
	}
	budget, err := machineinfo.OSVersionBudget()
	return err == nil && len(value) <= budget
}

var (
	platformSSOLimits = pssopolicy.LimitsV1()

	// PlatformSSOTenant selects the tenant already trusted for organisation sign-in.
	PlatformSSOTenant = OptionalText(Shipped, platformSSOMetadata("tenant", "Platform SSO: Entra tenant ID",
		"The tenant ID of your organisation sign-in connection. Register the device origin's Platform SSO callback on that same application."), len(uuid.Nil.String()), func(value string) bool {
		return canonicalid.Valid(value)
	})
	// PlatformSSOProfileURL names the configuration Mac Setup Assistant installs.
	PlatformSSOProfileURL = OptionalText(Shipped, platformSSOMetadata("profileUrl", "Platform SSO: profile URL",
		"Public HTTPS URL of the macOS configuration profile that enables registration during Setup Assistant. Do not use a URL with credentials."), platformSSOLimits.URLBytes, pssopolicy.ValidArtifactURL)
	// PlatformSSOManifestURL names the manifest for the provider extension package.
	PlatformSSOManifestURL = OptionalText(Shipped, platformSSOMetadata("manifestUrl", "Platform SSO: package manifest URL",
		"Public HTTPS URL of the manifest for the signed package containing the Microsoft Enterprise SSO plug-in. Do not use a URL with credentials."), platformSSOLimits.URLBytes, pssopolicy.ValidArtifactURL)
	// PlatformSSOProfiles selects the ADE profiles that require registration.
	PlatformSSOProfiles = TextList(Shipped, platformSSOMetadata("profiles", "Platform SSO: ADE profile IDs",
		"Save the tenant and both URLs first. Enter the assigned macOS ADE profile IDs exactly as shown in Apple enrolment. Exclude profiles requiring Setup Assistant web sign-in. An empty list leaves enrolment unchanged."), platformSSOLimits.Profiles, platformSSOLimits.IdentifierBytes, pssopolicy.ValidIdentifier, nil)
)

// AppleBusinessBinding saves the service and credential version atomically.
// Only these non-secret identifiers enter the settings or audit store. An
// empty value represents a disconnected instance.
var AppleBusinessBinding = OptionalText(Shipped, Metadata{
	Key:         "mdm.appleBusiness.binding",
	Group:       "apple-business",
	GroupLabel:  "Apple Business",
	Label:       "Device management service and key version",
	Description: "Set up the connection in Settings > Setup. The saved value is the service ID and key version joined by @. Do not enter the key itself.",
	Scope:       "This control plane",
	Applies:     "After restarting the control plane.",
}, appleBusinessServerLength+1+appleBusinessVersionLength, validAppleBusinessBinding)

// A fully qualified DNS name can use 254 presentation characters, including
// the root dot. The field also fits an IP literal and an optional TCP port.
const signingEndpointMaxLength = len("https://") + 254 + len(":65535/sign")

// MDMPushSigningEndpoint selects the trusted recipient of the CSR and the
// deployment's signing bearer. Only an Owner can save or reset it; a browser
// also needs recent in-session confirmation.
var MDMPushSigningEndpoint = Text(Shipped, Metadata{
	Key:         "mdm.push.signingEndpoint",
	Group:       "push-certificate",
	GroupLabel:  "Push certificate",
	Label:       "Push certificate signing URL",
	Description: "An exact HTTPS URL ending in /sign, with no credentials, query or fragment. Use only a signing service you trust with this instance's customer signing credential. The service must admit the server's outbound address. Changing this setting needs Owner confirmation.",
	Scope:       "This control plane",
	Applies:     "At the next signing attempt, including recovery. No restart is needed.",
}, signingEndpointMaxLength, signingendpoint.Valid, signingendpoint.Default)

// ReadMDMPushSigningEndpoint defaults only when there is no override. If a
// saved value cannot be read or used, never send its bearer to a different host.
func ReadMDMPushSigningEndpoint(ctx context.Context, source Source) (string, error) {
	if source == nil {
		return "", ErrUnavailable
	}
	raw, found, err := source.Lookup(ctx, MDMPushSigningEndpoint.Key())
	if err != nil {
		return "", err
	}
	if !found {
		return MDMPushSigningEndpoint.Default(), nil
	}
	canonical, err := MDMPushSigningEndpoint.Definition().Canonical(raw)
	var endpoint string
	if err != nil || json.Unmarshal(canonical, &endpoint) != nil {
		return "", ErrInvalidValue
	}
	return endpoint, nil
}

// LostModeLocationRetentionSeconds bounds how long the last Lost Mode location
// fix is kept. Read when a fix is stored, when one is read and by the
// maintenance sweep that deletes expired fixes. It replaces
// BREWMDM_MDM_LOCATION_RETENTION_SECONDS; the bounds match the
// mdm_device_locations CHECK.
var LostModeLocationRetentionSeconds = Integer(Shipped, Metadata{
	Key:         "mdm.lostMode.locationRetentionSeconds",
	Group:       groupLostMode,
	GroupLabel:  "Lost Mode",
	Label:       "Keep a Lost Mode location for",
	Description: "How long the last location a device in Lost Mode reported is kept before it is deleted. Only the most recent location is ever stored.",
	Scope:       "Every device in Lost Mode",
	Applies:     "The next time a location is stored or read, and at the next deletion sweep.",
}, UnitSeconds, int64(config.MinimumMDMLocationRetention.Seconds()), int64(config.MaximumMDMLocationRetention.Seconds()), int64(config.DefaultMDMLocationRetention.Seconds()))

// FileVaultRotateAfterReveal queues a FileVault personal recovery key rotation
// a set time after the Mac's current key is first revealed (#340 AC3). It
// ships off: a rotation replaces a key someone may have written down, so an
// Owner opts in. Read by the maintenance sweep in
// internal/mdm/filevault/rotation, before each pass and again for each device.
var FileVaultRotateAfterReveal = Boolean(Shipped, Metadata{
	Key:         "mdm.fileVault.rotateAfterReveal",
	Group:       groupFileVault,
	GroupLabel:  "FileVault",
	Label:       "Rotate a FileVault recovery key after reveal",
	Description: "Replace a Mac's personal recovery key after someone reveals it. The revealed key keeps working until the Mac reports its new key.",
	Effect:      "Turned on, BrewMDM sends RotateFileVaultKey to a Mac after its key is revealed, without anyone asking. A key someone wrote down stops working once the Mac reports its new key.",
	Scope:       "Macs whose FileVault recovery key is escrowed",
	Applies:     "At the next rotation check. Already queued rotations are unchanged.",
}, false)

// FileVaultRotateAfterRevealDelaySeconds is how long after the first reveal
// of a key its rotation is queued. Read with FileVaultRotateAfterReveal.
var FileVaultRotateAfterRevealDelaySeconds = Integer(Shipped, Metadata{
	Key:         "mdm.fileVault.rotateAfterRevealDelaySeconds",
	Group:       groupFileVault,
	GroupLabel:  "FileVault",
	Label:       "Rotate a revealed FileVault recovery key after",
	Description: "Time from the first reveal of a recovery key to its rotation, when rotation after reveal is on. Another reveal of the same key does not restart the timer.",
	Scope:       "Macs whose FileVault recovery key is escrowed",
	Applies:     "At the next rotation check. Already queued rotations are unchanged.",
}, UnitSeconds, 60, 7*24*60*60, 60*60)

// EndpointStoppedReportingSeconds is how long an endpoint may stay silent
// before the liveness detector raises a stopped-reporting notification. Read
// by the detector on every pass. It replaces
// BREWMDM_ENDPOINT_STOPPED_REPORTING_THRESHOLD_SECONDS.
var EndpointStoppedReportingSeconds = Integer(Shipped, Metadata{
	Key:         "notifications.endpointStoppedReportingSeconds",
	Group:       groupNotifications,
	GroupLabel:  "Notifications",
	Label:       "Report an endpoint as stopped after",
	Description: "How long an endpoint can stay silent before BrewMDM raises a stopped-reporting notification for it.",
	Scope:       "Whole fleet",
	Applies:     "At the next check for silent endpoints.",
}, UnitSeconds, 15*60, 90*24*60*60, int64(config.DefaultEndpointStoppedReportingThreshold.Seconds()))

// ApprovedPublisherTeams are the Developer ID teams, beyond the publishers of
// BrewMDM's built-in catalogue titles, whose signed installer packages an
// Owner may add to the signed package catalogue. Read by catalogue admission
// each time it creates an item, admits a revision or reports which publishers
// it trusts (#1606). An empty list leaves the built-in publishers only.
var ApprovedPublisherTeams = TextList(Shipped, Metadata{
	Key:         "packages.approvedPublisherTeams",
	Group:       groupPackages,
	GroupLabel:  "Signed packages",
	Label:       "Approved package publishers",
	Description: "Apple Developer ID team identifiers (ten capital letters and digits) whose signed installer packages can be added to the signed package catalogue, in addition to the publishers of BrewMDM's built-in titles. A package is still refused unless Apple's Developer ID chain, its signature and every file in it verify.",
	Scope:       "The signed package catalogue",
	Applies:     "The next time a package or a revision is added.",
}, 64, 10, validPublisherTeam, nil)

// Bounds of the reviewed-release check interval. They are this repository's
// schedule choice for public vendor metadata, not a protocol limit.
const (
	minimumReleaseCheckIntervalSeconds = 15 * 60
	maximumReleaseCheckIntervalSeconds = 7 * 24 * 60 * 60
	defaultReleaseCheckIntervalSeconds = 6 * 60 * 60
)

// PackageReleaseCheckIntervalSeconds is how often the server asks each built-in
// catalogue title's vendor metadata for its latest version. The check reads
// one small public document per title and never downloads a package, approves a
// revision or changes an assignment. Read by the release check worker before
// every round (internal/mdm/pkgcatalogue.TitleReleaseChecker, #1580).
var PackageReleaseCheckIntervalSeconds = Integer(Shipped, Metadata{
	Key:         "packages.releaseCheckIntervalSeconds",
	Group:       groupPackages,
	GroupLabel:  "Signed packages",
	Label:       "Check vendors for new package versions every",
	Description: "How often the server reads each built-in title's vendor release metadata to learn its latest version, which the title patch report shows beside the versions installed on Macs. Nothing is downloaded, staged or approved by this check.",
	Scope:       "Every built-in catalogue title that has a reviewed release source",
	Applies:     "Within about a minute for a title that is waiting; a check already running finishes first.",
}, UnitSeconds, minimumReleaseCheckIntervalSeconds, maximumReleaseCheckIntervalSeconds, defaultReleaseCheckIntervalSeconds)

var publisherTeamPattern = regexp.MustCompile(`^[A-Z0-9]{10}$`)

func validPublisherTeam(value string) bool { return publisherTeamPattern.MatchString(value) }

// AuditStreamAllowPrivateDestinations lets the audit log stream deliver to a
// collector on a private address (an internal HTTPS or syslog collector). Read
// by the stream sender on every delivery attempt (internal/auditstream
// NetSender, composed in cmd/brewmdmd). Loopback, link-local and cloud metadata
// addresses stay refused whatever it says. It ships off.
var AuditStreamAllowPrivateDestinations = Boolean(Shipped, Metadata{
	Key:         "auditStream.allowPrivateDestinations",
	Group:       groupAuditStream,
	GroupLabel:  "Audit log stream",
	Label:       "Allow private collector addresses",
	Description: "Lets the audit log stream deliver to a collector on a private network address, such as an internal HTTPS or syslog collector. Risk: an Owner or Admin with governance authority can turn this on, and the server will then connect to any private address the destination names, so only turn it on when your collector is internal. Loopback, link-local and cloud metadata addresses are always refused.",
	Scope:       "The audit log stream",
	Applies:     "At the next delivery attempt.",
}, false)

// sessionLimits are the console session bounds of api/admin-api-limits.v1.json.
// The embedded manifest is checked by its own reader and tests; a manifest that
// does not parse stops the process here, as a malformed registration does.
var sessionLimits = func() adminapi.Limits {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		panic("runtimesettings: " + err.Error())
	}
	return limits
}()

// SessionIdleTimeoutSeconds ends a console session that has made no request
// for this long. Read by the browser session gate and the other session checks
// of internal/auth (auth.UseGeneralSessionLifetimes names them) on every
// request, sign-in and refresh, through the transaction that checks the
// session, so a change applies to sessions already signed in at their next
// request. The shipped default is the protocol's general-session idle lifetime;
// the bounds are api/admin-api-limits.v1.json's.
var SessionIdleTimeoutSeconds = Integer(Shipped, Metadata{
	Key:         "sessions.idleTimeoutSeconds",
	Group:       groupSessions,
	GroupLabel:  "Console sessions",
	Label:       "Sign out after inactivity",
	Description: "A console session that makes no request for this long ends, and the next page asks the user to sign in again. A change applies to everyone already signed in from their next request.",
	Scope:       "Everyone signed in to the console",
	Applies:     "At each person's next request.",
}, UnitSeconds, int64(sessionLimits.SessionIdleTimeoutMinimumSeconds), int64(sessionLimits.SessionIdleTimeoutMaximumSeconds), int64(browserauth.BrowserAuthGeneralSessionIdleLifetimeSeconds)) // #nosec G115 -- the limits reader bounds every session member to MaxInt32.

// SessionAbsoluteLifetimeSeconds ends every console session this long after
// sign-in, however active it is. Read with SessionIdleTimeoutSeconds. A shorter
// value ends existing sessions that are already older at their next request; a
// longer one applies to sessions signed in after the change, since a request
// never extends a session past the end it was issued with.
var SessionAbsoluteLifetimeSeconds = Integer(Shipped, Metadata{
	Key:         "sessions.absoluteLifetimeSeconds",
	Group:       groupSessions,
	GroupLabel:  "Console sessions",
	Label:       "End every session after",
	Description: "The longest a console session lasts from sign-in, however active it is. A shorter value ends sessions already older than it at their next request; a longer one applies from each user's next sign-in.",
	Scope:       "Everyone signed in to the console",
	Applies:     "A shorter value at each person's next request, a longer one from their next sign-in.",
}, UnitSeconds, int64(sessionLimits.SessionAbsoluteLifetimeMinimumSeconds), int64(sessionLimits.SessionAbsoluteLifetimeMaximumSeconds), int64(browserauth.BrowserAuthGeneralSessionAbsoluteLifetimeSeconds)) // #nosec G115 -- the limits reader bounds every session member to MaxInt32.

// IgnoredProxyCookies names the cookies an identity-aware proxy in front of
// the console adds to the requests it forwards, such as CF_Authorization from
// Cloudflare Access (#2953). Read by every route that admits an API token or
// agent credential (internal/httpapi, withoutProxyCookies), only when a
// request carries a Cookie header: a request whose cookies are all listed is
// admitted with them removed, and any other cookie still refuses it. The
// bounds follow the other text lists here; BrewMDM's own cookie names can
// never be listed (validProxyCookieName).
var IgnoredProxyCookies = TextList(Shipped, Metadata{
	Key:         "apiTokens.ignoredProxyCookies",
	Group:       groupAPITokens,
	GroupLabel:  "API tokens",
	Label:       "Proxy cookies to ignore on API token requests",
	Description: "Cookie names that an identity-aware proxy in front of the console adds to the requests it forwards, such as CF_Authorization from Cloudflare Access. A request made with an API token or agent credential that carries only these cookies is accepted, and the cookies are removed before BrewMDM reads the request. Any other cookie still refuses it. BrewMDM's own cookies cannot be listed.",
	Scope:       "Every request made with an API token or agent credential",
	Applies:     "At the next request.",
}, 16, 128, validProxyCookieName, []string{"CF_Authorization"})

// validProxyCookieName accepts a name that the request Cookie header parser
// the bearer routes use (http.ParseCookie) yields exactly, which is an RFC 6265
// token, and that is not one of BrewMDM's own. Every BrewMDM cookie name
// contains "brewmdm" (the __Host-brewmdm- session, CSRF and sign-in cookies),
// so the reservation covers those and any added later, whatever their case.
func validProxyCookieName(value string) bool {
	cookies, err := http.ParseCookie(value + "=x")
	return err == nil && len(cookies) == 1 && cookies[0].Name == value && !strings.Contains(strings.ToLower(value), "brewmdm")
}

// CertificateExpiryThreshold is the shared fleet inventory and alert window.
var CertificateExpiryThreshold = RegisterFleetCertificateExpiryThreshold(Shipped)

// CertificateListCadenceSeconds is the interval between scheduled
// CertificateList queries of one enrolment (#1597). Read by the MDM
// maintenance sweep on every pass. It ships at a day; a certificate profile
// install still asks again at once.
var CertificateListCadenceSeconds = Integer(Shipped, Metadata{
	Key:         "mdm.inventory.certificateListCadenceSeconds",
	Group:       groupInventory,
	GroupLabel:  "Device inventory",
	Label:       "Ask devices for their certificates every",
	Description: "How often BrewMDM asks each Mac, iPhone and iPad that allows inspection for the certificates it holds, so the device page can show which ones expire soon. A device is also asked straight after it installs a certificate profile.",
	Scope:       "Every device that allows inspection",
	Applies:     "At the next inventory sweep.",
}, UnitSeconds, 60*60, 30*24*60*60, 24*60*60)

// CriticalVulnerabilityGraceDays is how many whole days an open critical
// vulnerability finding may stay open before the device posture rule
// critical-vulnerabilities fails the Mac. Read by the posture evaluation on
// every fleet, device, sweep, report and export read (internal/posture). It
// ships at 15 days, the window from initial detection that CISA's published
// remediation guidance recommends for critical findings.
var CriticalVulnerabilityGraceDays = Integer(Shipped, Metadata{
	Key:         "compliance.criticalVulnerabilityGraceDays",
	Group:       groupCompliance,
	GroupLabel:  "Device compliance",
	Label:       "Days a critical vulnerability may stay open",
	Description: "A Mac fails the critical vulnerabilities compliance rule once an open critical vulnerability finding on one of its Homebrew packages was first detected more than this many days ago. 0 fails it as soon as a critical finding is open.",
	Scope:       "Every Mac",
	Applies:     "At the next compliance evaluation.",
}, "", 0, 365, 15)

// MinimumHomebrewVersion is the supported Homebrew release: the oldest one a
// Mac may run and still pass the device posture rule homebrew-current. Homebrew
// publishes no supported-release record the server reads, so the Owner names
// it. Read by the posture evaluation on every fleet, device, sweep, report and
// export read (internal/posture). It ships empty, and the rule ships switched
// off.
var MinimumHomebrewVersion = OptionalText(Shipped, Metadata{
	Key:         "compliance.minimumHomebrewVersion",
	Group:       groupCompliance,
	GroupLabel:  "Device compliance",
	Label:       "Minimum Homebrew release",
	Description: "The oldest Homebrew release a Mac may run, such as 4.6.0. A Mac whose agent reports an older one fails the Homebrew up to date compliance rule. That rule ships switched off; switch it on under Compliance. Empty leaves it with nothing to judge by.",
	Scope:       "Every Mac with the agent",
	Applies:     "At the next compliance evaluation.",
}, 32, validHomebrewRelease)

var homebrewReleasePattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,5})(\.(0|[1-9][0-9]{0,5})){2}$`)

func validHomebrewRelease(value string) bool { return homebrewReleasePattern.MatchString(value) }

// postureLimits are the device compliance bounds of api/posture-limits.v1.json,
// read as sessionLimits is.
var postureLimits = func() adminapi.PostureLimits {
	limits, err := adminapi.PostureLimitsV1()
	if err != nil {
		panic("runtimesettings: " + err.Error())
	}
	return limits
}()

// ComplianceEvidenceMaximumAgeSeconds is how long a device's report counts as
// current evidence for a posture rule (#1697). Read with
// ComplianceOfflineDeadlineSeconds by every posture evaluation: the fleet,
// device, sweep, report and export reads (internal/posture). Its shipped
// default and bounds are api/posture-limits.v1.json's.
var ComplianceEvidenceMaximumAgeSeconds = Integer(Shipped, Metadata{
	Key:         "compliance.evidenceMaximumAgeSeconds",
	Group:       groupCompliance,
	GroupLabel:  "Device compliance",
	Label:       "Device reports count as current for",
	Description: "A compliance rule whose newest report from the device is older than this is stale: the answer is unknown, which is neither a pass nor a failure. It cannot be longer than the offline deadline.",
	Effect:      "Applies to the whole fleet at the next evaluation. It does not change what a device reported or when it was last seen, and sends nothing to any device.",
	Scope:       "Whole fleet",
	Applies:     "At the next compliance evaluation.",
}, UnitSeconds, int64(postureLimits.FactMaxAgeMinimum/time.Second), int64(postureLimits.FactMaxAgeMaximum/time.Second), int64(postureLimits.FactMaxAge/time.Second))

// ComplianceOfflineDeadlineSeconds is how long a device may go without contact
// before it is non-compliant whatever it last reported (#1697). Read with
// ComplianceEvidenceMaximumAgeSeconds. Its shipped default and bounds are
// api/posture-limits.v1.json's.
var ComplianceOfflineDeadlineSeconds = Integer(Shipped, Metadata{
	Key:         "compliance.offlineDeadlineSeconds",
	Group:       groupCompliance,
	GroupLabel:  "Device compliance",
	Label:       "A device is non-compliant when not seen for",
	Description: "A device that has not contacted the server for longer than this is non-compliant, whatever its last reports said. It cannot be shorter than the time device reports count as current.",
	Effect:      "Applies to the whole fleet at the next evaluation, so subscribed notifications follow it. It does not change when a device was last seen, and sends nothing to any device.",
	Scope:       "Whole fleet",
	Applies:     "At the next compliance evaluation.",
}, UnitSeconds, int64(postureLimits.OfflineNonCompliantMinimum/time.Second), int64(postureLimits.OfflineNonCompliantMaximum/time.Second), int64(postureLimits.OfflineNonCompliant/time.Second))

// A device cannot be offline-non-compliant before its reports are stale, as
// the limits file requires of the shipped defaults.
func init() {
	AtMost(Shipped, ComplianceEvidenceMaximumAgeSeconds, ComplianceOfflineDeadlineSeconds)
}

// inventoryLimits are the device inventory schedule bounds of
// internal/mdm/inventory/inventory-limits.v1.json, read as sessionLimits is.
var inventoryLimits = func() inventory.Limits {
	limits, err := inventory.LimitsV1()
	if err != nil {
		panic("runtimesettings: " + err.Error())
	}
	return limits
}()

// InstalledApplicationsCadenceSeconds is the interval between scheduled
// InstalledApplicationList queries of one Mac, iPhone or iPad (#1699). Read by the
// MDM maintenance sweep on every pass, at both the due check that selects
// devices and the locked recheck before the command is queued, so a change
// applies at the next sweep. Its shipped default and bounds are
// inventory-limits.v1.json's.
var InstalledApplicationsCadenceSeconds = Integer(Shipped, Metadata{
	Key:         "mdm.inventory.installedApplicationsCadenceSeconds",
	Group:       groupInventory,
	GroupLabel:  "Device inventory",
	Label:       "Ask devices for their installed apps every",
	Description: "How often BrewMDM asks each supervised or device-enrolled Mac, iPhone and iPad that allows application inspection for every app installed on it. User Enrollment devices and devices in Lost Mode are not asked. This sets the installed-app inventory only; security and passcode evidence has its own interval.",
	Effect:      "Applies at the next sweep. It changes how often devices are asked, not what is stored, and does not ask any device at once.",
	Scope:       "Every Mac, iPhone and iPad that is asked",
	Applies:     "At the next inventory sweep.",
}, UnitSeconds, int64(inventoryLimits.InstalledApplicationsCadenceMinimumSeconds), int64(inventoryLimits.InstalledApplicationsCadenceMaximumSeconds), int64(inventoryLimits.InstalledApplicationsCadenceSeconds)) // #nosec G115 -- the limits reader bounds these members to positive values.

// SecurityInfoCadenceSeconds is the interval between scheduled SecurityInfo
// queries of one iPhone or iPad (#1699). Read with
// InstalledApplicationsCadenceSeconds, and independent of it.
var SecurityInfoCadenceSeconds = Integer(Shipped, Metadata{
	Key:         "mdm.inventory.securityInfoCadenceSeconds",
	Group:       groupInventory,
	GroupLabel:  "Device inventory",
	Label:       "Ask iPhones and iPads for security evidence every",
	Description: "How often BrewMDM asks each supervised or device-enrolled iPhone and iPad that allows security inspection for its security information, which is the passcode evidence the compliance rules read. User Enrollment devices, Macs and devices in Lost Mode are not asked. This sets security evidence only; the installed-app inventory has its own interval.",
	Effect:      "Applies at the next sweep. It changes how often devices are asked, not what is stored, and does not ask any device at once.",
	Scope:       "Every iPhone and iPad that is asked",
	Applies:     "At the next inventory sweep.",
}, UnitSeconds, int64(inventoryLimits.SecurityInfoCadenceMinimumSeconds), int64(inventoryLimits.SecurityInfoCadenceMaximumSeconds), int64(inventoryLimits.SecurityInfoCadenceSeconds)) // #nosec G115 -- the limits reader bounds these members to positive values.

// DeviceInformationCadenceSeconds sets the interval between full, eligible
// device information queries of one enrolment.
var DeviceInformationCadenceSeconds = Integer(Shipped, Metadata{
	Key:         "mdm.inventory.deviceInformationCadenceSeconds",
	Group:       groupInventory,
	GroupLabel:  "Device inventory",
	Label:       "Ask devices for their device information every",
	Description: "How often BrewMDM asks eligible devices for information such as their name, OS version and storage. Each request includes only the fields the device and its enrolment allow.",
	Scope:       "Every eligible device",
	Applies:     "At the next inventory sweep. A request already queued is not replaced.",
}, UnitSeconds, int64(inventoryLimits.DeviceInformationCadenceMinimumSeconds), int64(inventoryLimits.DeviceInformationCadenceMaximumSeconds), int64(inventoryLimits.DeviceInformationCadenceSeconds))

// ProfileListCadenceSeconds sets the interval between profile lists of one
// enrolment with the issued inspection right.
var ProfileListCadenceSeconds = Integer(Shipped, Metadata{
	Key:         "mdm.inventory.profileListCadenceSeconds",
	Group:       groupInventory,
	GroupLabel:  "Device inventory",
	Label:       "Ask devices for their installed profiles every",
	Description: "How often BrewMDM asks eligible devices for the configuration profiles they report. The device's enrolment determines which profiles it can report.",
	Scope:       "Every eligible device that allows profile inspection",
	Applies:     "At the next inventory sweep. A request already queued is not replaced.",
}, UnitSeconds, int64(inventoryLimits.ProfileListCadenceMinimumSeconds), int64(inventoryLimits.ProfileListCadenceMaximumSeconds), int64(inventoryLimits.ProfileListCadenceSeconds))

// AttributeScriptIntervalSeconds is how often a Mac runs each custom attribute
// script that follows the shipped interval (#2939). Read when a signed policy is
// issued (internal/policy), so no script revision changes and stored values stay
// current. A script published with another interval keeps its own. The default
// and bounds are internal/customattribute/script-limits.v1.json's.
var AttributeScriptIntervalSeconds = Integer(Shipped, Metadata{
	Key:         "customAttributes.scriptIntervalSeconds",
	Group:       groupInventory,
	GroupLabel:  "Device inventory",
	Label:       "Run custom attribute scripts every",
	Description: "How often each Mac runs the scripts that collect custom attribute values. A script given its own interval keeps it.",
	Scope:       "Every Mac whose agent can run attribute scripts",
	Applies:     "When the Mac next fetches its policy.",
}, UnitSeconds, attributeScriptLimits.IntervalMinimumSeconds, attributeScriptLimits.IntervalMaximumSeconds, attributeScriptLimits.IntervalDefaultSeconds)

var attributeScriptLimits = func() customattribute.ScriptLimits {
	limits, err := customattribute.ScriptLimitsV1()
	if err != nil {
		panic("runtimesettings: " + err.Error())
	}
	return limits
}()

// organisationLimits are the organisation and employee support bounds of
// api/organisation-limits.v1.json, read as sessionLimits is.
var organisationLimits = func() adminapi.OrganisationLimits {
	limits, err := adminapi.OrganisationLimitsV1()
	if err != nil {
		panic("runtimesettings: " + err.Error())
	}
	return limits
}()

const groupOrganisationLabel = "Organisation and employee support"

// The organisation's name and employee support contact (#1702), set once. Each
// ships empty, and an empty one is omitted wherever the rest is shown
// (Organisation names the readers). They are never the mail sender, its
// credentials or a reply address.
var (
	OrganisationDisplayName = OptionalText(Shipped, Metadata{
		Key:         "organisation.displayName",
		Group:       groupOrganisation,
		GroupLabel:  groupOrganisationLabel,
		Label:       "Organisation name",
		Description: "The organisation employees see managing their device: in the enrolment profile on a newly enrolled device and at the foot of the email BrewMDM sends people. Empty keeps BrewMDM's own presentation.",
		Scope:       "Everyone BrewMDM emails, and newly enrolled devices",
		Applies:     "The next email sent and the next enrolment profile issued.",
	}, organisationLimits.DisplayNameMaximumCharacters, validOrganisationText)
	OrganisationHelpDeskName = OptionalText(Shipped, Metadata{
		Key:         "organisation.helpDeskName",
		Group:       groupOrganisation,
		GroupLabel:  groupOrganisationLabel,
		Label:       "Help desk name",
		Description: "What your help desk is called, shown with the support contact in the email BrewMDM sends people. Optional.",
		Scope:       "Everyone BrewMDM emails",
		Applies:     "The next email sent.",
	}, organisationLimits.HelpDeskNameMaximumCharacters, validOrganisationText)
	OrganisationSupportEmail = OptionalText(Shipped, Metadata{
		Key:         "organisation.supportEmail",
		Group:       groupOrganisation,
		GroupLabel:  groupOrganisationLabel,
		Label:       "Support email",
		Description: "The address employees write to for help, such as help@example.com. Shown in the email BrewMDM sends people, and the default support email of a new Automated Device Enrolment profile. BrewMDM never sends from it. Optional.",
		Scope:       "Everyone BrewMDM emails, and new Automated Device Enrolment profiles",
		Applies:     "The next email sent and the next profile defined.",
	}, organisationLimits.SupportEmailMaximumCharacters, validSupportEmail)
	OrganisationSupportPhone = OptionalText(Shipped, Metadata{
		Key:         "organisation.supportPhone",
		Group:       groupOrganisation,
		GroupLabel:  groupOrganisationLabel,
		Label:       "Support phone",
		Description: "The number employees call for help: digits, spaces and + ( ) . -, with an optional ext. number. Shown in the email BrewMDM sends people, and the default support phone of a new Automated Device Enrolment profile. Optional.",
		Scope:       "Everyone BrewMDM emails, and new Automated Device Enrolment profiles",
		Applies:     "The next email sent and the next profile defined.",
	}, organisationLimits.SupportPhoneMaximumCharacters, validSupportPhone)
	OrganisationSupportLink = OptionalText(Shipped, Metadata{
		Key:         "organisation.supportLink",
		Group:       groupOrganisation,
		GroupLabel:  groupOrganisationLabel,
		Label:       "Support link",
		Description: "An https address of your help desk, shown in the email BrewMDM sends people. Apple's enrolment profiles have no field for it. Optional.",
		Scope:       "Everyone BrewMDM emails",
		Applies:     "The next email sent.",
	}, organisationLimits.SupportLinkMaximumCharacters, validSupportLink)
	OrganisationHelpText = OptionalText(Shipped, Metadata{
		Key:         "organisation.helpText",
		Group:       groupOrganisation,
		GroupLabel:  groupOrganisationLabel,
		Label:       "Help text",
		Description: "A short note on how to get help, shown to employees in the management app on their iPhone or iPad. Optional.",
		Scope:       "The management app on iPhones and iPads",
		Applies:     "The next time the app asks.",
	}, organisationLimits.HelpTextMaximumCharacters, validOrganisationText)
	OrganisationPrivacyPolicyLink = OptionalText(Shipped, Metadata{
		Key:         "organisation.privacyPolicyLink",
		Group:       groupOrganisation,
		GroupLabel:  groupOrganisationLabel,
		Label:       "Privacy policy link",
		Description: "An https address of your privacy policy, shown in the management app on an iPhone or iPad. Optional.",
		Scope:       "The management app on iPhones and iPads",
		Applies:     "The next time the app asks.",
	}, organisationLimits.PrivacyLinkMaximumCharacters, validSupportLink)
)

// The maintenance jobs' own cadence and batch bounds and defaults are the
// protocol's (maintenance limits), never numbers of this repository. The
// scheduler reads each value at the end of a run and again every few seconds
// while it waits, so a saved change needs no restart.
//
// The transient-state job keeps the batch size it first ran with so a replay
// can read the original receipt. The retired invitation job has no settings.

// MaintenanceTransientCadenceSeconds is how often the job that deletes expired
// transient sign-in and device state runs. It replaces
// the retired transient cadence environment override.
var MaintenanceTransientCadenceSeconds = Integer(Shipped, Metadata{
	Key:         "maintenance.transient.cadenceSeconds",
	Group:       groupMaintenance,
	GroupLabel:  "Database maintenance",
	Label:       "Clean up expired sign-in and device state every",
	Description: "How often the job that deletes expired short-lived sign-in and device state runs. How long that state is kept is fixed by the product; this only sets how soon expired rows are removed.",
	Scope:       "Every server instance, for the one shared job",
	Applies:     "Within about half a minute for a job that is waiting; a job already running finishes first.",
}, UnitSeconds, int64(maintenancelimits.RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds), int64(maintenancelimits.RetentionMaintenanceV1MaintenanceCadenceMaximumSeconds), int64(maintenancelimits.RetentionMaintenanceV1TransientMaintenanceCadenceSeconds))

// MaintenanceTransientBatchSize is how many rows one pass of the transient
// cleanup job selects. It replaces the retired transient batch environment
// override. A run keeps the batch it first ran with
// (maintenance.TransientRetentionTask).
var MaintenanceTransientBatchSize = Integer(Shipped, Metadata{
	Key:         "maintenance.transient.batchSize",
	Group:       groupMaintenance,
	GroupLabel:  "Database maintenance",
	Label:       "Expired sign-in and device rows per cleanup pass",
	Description: "How many rows one pass of the expired sign-in and device state cleanup selects. A larger batch clears a backlog sooner and holds the database longer on each pass. It does not change how long that state is kept.",
	Scope:       "Every server instance, for the one shared job",
	Applies:     "At the next pass of the job. A pass that is being retried keeps the batch it started with.",
}, "", int64(maintenancelimits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum), int64(maintenancelimits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum), int64(maintenancelimits.RetentionMaintenanceV1TransientMaintenanceBatchSize))

// MaintenanceQuotaCadenceSeconds is how often the job that removes spent
// request-quota counters runs. It replaces the retired quota cadence
// environment override.
var MaintenanceQuotaCadenceSeconds = Integer(Shipped, Metadata{
	Key:         "maintenance.quota.cadenceSeconds",
	Group:       groupMaintenance,
	GroupLabel:  "Database maintenance",
	Label:       "Clean up spent request-quota counters every",
	Description: "How often the job that removes request-quota counters nobody can still use runs. Counters still in force are never removed.",
	Scope:       "Every server instance, for the one shared job",
	Applies:     "Within about half a minute for a job that is waiting; a job already running finishes first.",
}, UnitSeconds, int64(maintenancelimits.RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds), int64(maintenancelimits.RetentionMaintenanceV1MaintenanceCadenceMaximumSeconds), int64(maintenancelimits.RetentionMaintenanceV1QuotaMaintenanceCadenceSeconds))

// MaintenanceQuotaBatchSize is how many request-quota counters one pass of the
// cleanup job examines. It replaces the retired quota batch environment
// override.
var MaintenanceQuotaBatchSize = Integer(Shipped, Metadata{
	Key:         "maintenance.quota.batchSize",
	Group:       groupMaintenance,
	GroupLabel:  "Database maintenance",
	Label:       "Request-quota counters examined per cleanup pass",
	Description: "How many counters one pass of the request-quota cleanup examines. A larger batch clears a backlog sooner and holds the database longer on each pass.",
	Scope:       "Every server instance, for the one shared job",
	Applies:     "At the next pass of the job.",
}, "", int64(maintenancelimits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum), int64(maintenancelimits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum), int64(maintenancelimits.RetentionMaintenanceV1QuotaMaintenanceBatchSize))

// SystemShutdownDrainSeconds is how long a stopping node keeps answering
// requests after it fails readiness, so a load balancer stops routing to it
// before its connections close. The wait happens only while another node is
// live and serving: a single node stops at once. The bound comes from
// api/admin-api-limits.v1.json.
var SystemShutdownDrainSeconds = Integer(Shipped, Metadata{
	Key:         "system.shutdownDrainSeconds",
	Group:       groupNodes,
	GroupLabel:  "Control plane nodes",
	Label:       "Keep answering requests after a node is told to stop for",
	Description: "When a node is told to stop and another node is serving, it reports not ready at once and keeps answering requests for this long, so the load balancer can stop sending it traffic first. Set it a little longer than the load balancer takes to notice a failed readiness check, and keep it shorter than the time the host allows a process to stop. A deployment with one node never waits.",
	Scope:       "Every control plane node, when it is told to stop",
	Applies:     "At the next stop of each node.",
}, UnitSeconds, 0, int64(sessionLimits.SystemShutdownDrainSecondsMaximum), 5) // #nosec G115 -- the limits reader bounds it below 2^31.

const enrolmentPageGroup = "enrolment-page"

// EnrolmentPageEnabled opens the portal to people with active linked accounts.
// It has a switch because admitted users can enrol without an administrator.
var EnrolmentPageEnabled = Boolean(Shipped, Metadata{
	Key:         "enrolmentPage.enabled",
	Group:       enrolmentPageGroup,
	GroupLabel:  "Enrolment page",
	Label:       "Let people enrol their own Mac",
	Description: "Opens the enrolment page at /enrol. People with an active account can sign in, download the enrolment profile when available, and become the device's custodian.",
	Effect:      "When the agent and console share an origin, the portal can offer agent setup. Otherwise an administrator delivers agent enrolment. Use the directory group limit to decide who can use the portal.",
	Scope:       "Whole organisation",
	Applies:     "The next sign-in or download. Macs already enrolled are not affected.",
}, true)

// EnrolmentPageSCIMGroups limits the portal to active members of any saved
// directory group. An empty list imposes no group requirement.
var EnrolmentPageSCIMGroups = TextList(Shipped, Metadata{
	Key:         "enrolmentPage.scimGroups",
	Group:       enrolmentPageGroup,
	GroupLabel:  "Enrolment page",
	Label:       "Limit the enrolment page to directory groups",
	Description: "Enter the SCIM group identifiers your directory provisions, not their display names. Only active members of at least one listed group can enrol. Leave empty to admit every active user.",
	Scope:       "The enrolment page",
	Applies:     "The next sign-in or download on the page.",
}, 64, 256, validOrganisationText, nil)

var (
	accountDrivenMac    = accountDrivenMode("mac", "Mac")
	accountDrivenIPhone = accountDrivenMode("iphone", "iPhone")
	accountDrivenIPad   = accountDrivenMode("ipad", "iPad")
)

// The bounds of MDMIdentityRenewalDays. The longest stays well inside the
// one-year identity lifetime, so a fresh identity is never due at once.
const (
	MinimumMDMIdentityRenewalDays = 30
	MaximumMDMIdentityRenewalDays = 180
)

// MaximumMDMIdentityRenewalWindow is the longest window any saved value sets.
const MaximumMDMIdentityRenewalWindow = MaximumMDMIdentityRenewalDays * 24 * time.Hour

// MDMEnrolmentIdentityProtocol applies only to new device profiles.
var MDMEnrolmentIdentityProtocol = Text(Shipped, Metadata{
	Key: "mdm.enrolment.identityProtocol", Group: groupEnrolment, GroupLabel: "MDM enrolment",
	Label:       "Device identity protocol",
	Description: "Use scep for standard enrolment or acme to require hardware attestation. Devices without attestation cannot complete ACME enrolment. The built-in CA always issues acme identities. To have your own certificate authority issue scep identities, open Settings > Setup > Enrolment identity issuer.",
	Scope:       "New Automated Device Enrolment and downloadable device profiles",
	Applies:     "When the next profile is issued. Existing identities keep their protocol.",
}, 4, func(value string) bool { return value == "scep" || value == "acme" }, "scep")

// MDMIdentityRenewalDays is how long before a device's MDM identity expires
// the maintenance sweep queues a same-lineage enrolment profile replacement
// (#2876). Read by that sweep and by the enrolment detail's renewal state.
// It ships at 90 days, a quarter of the one-year identity, so a device that
// is offline for weeks still has many daily attempts before the identity lapses.
var MDMIdentityRenewalDays = Integer(Shipped, Metadata{
	Key:         "mdm.enrolment.identityRenewalDays",
	Group:       groupEnrolment,
	GroupLabel:  "MDM enrolment",
	Label:       "Renew the device management identity (days before expiry)",
	Description: "How many days before a Mac, iPhone or iPad's management identity certificate expires BrewMDM sends it a replacement enrolment profile with a new identity. The device stays enrolled and keeps its settings. A longer window gives a device that is often offline more daily attempts. Each enrolment record shows its identity's expiry and renewal state.",
	Scope:       "Every enrolled Mac, iPhone and iPad except User Enrollment",
	Applies:     "At the next maintenance sweep, within about a minute. A replacement already queued is still delivered.",
}, "", MinimumMDMIdentityRenewalDays, MaximumMDMIdentityRenewalDays, 90)

// MDMIdentityRenewalWindow is the saved renewal window as a duration. A source
// that cannot answer yields the shipped window: renewal is a background task,
// and the shipped window is the safe reading.
func MDMIdentityRenewalWindow(ctx context.Context, source Source) time.Duration {
	return time.Duration(MDMIdentityRenewalDays.GetOrDefault(ctx, source)) * 24 * time.Hour
}

// managementAppBundle is the bundle identifier shape the agent's app reports
// already accept: an ASCII letter or digit, then letters, digits, dots and
// hyphens.
var managementAppBundle = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)

// ManagementAppBundleID names the management app (#1720): the app people open
// to see optional apps and packages and start installing them. Apple shows an
// optional declaration only inside an app built with its Managed App
// Distribution framework, so a service that offers optional items has to
// provide one. Read by the System View readiness check
// (pkgcatalogue.ReadSelfServiceOffers), which looks for the app in the
// selected device's current managed app report. It ships empty because
// BrewMDM does not yet ship a management app of its own.
var ManagementAppBundleID = OptionalText(Shipped, Metadata{
	Key:         "mdm.managementApp.bundleId",
	Group:       groupManagementApp,
	GroupLabel:  "Management app",
	Label:       "Management app bundle ID",
	Description: "The bundle ID of the app people use to install optional apps and packages, such as com.example.selfservice. Apple shows optional items only inside a management app built with its Managed App Distribution framework, so deploy that app to devices as a required app. When you check a Mac for the System View, BrewMDM looks for this app in the Mac's managed app report. On every iPhone and iPad that has the app managed, BrewMDM also gives it its server address and, when set, the organisation name, so the app needs no sign-in. Leave empty when you have no management app.",
	Scope:       "System View readiness checks on every Mac, and the app's configuration on every iPhone and iPad that has it",
	Applies:     "The next System View readiness check. On iPhones and iPads, the app's configuration the next time each device checks in or the server's maintenance sweep runs.",
}, appobservation.AppObservationReceiptsV1BundleIdentifierUtf8Bytes, managementAppBundle.MatchString)

// managementAppStoreIDPattern is a positive whole number with no sign, leading
// zero or separator: the digits of an App Store link (".../id1234567890").
var managementAppStoreIDPattern = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)

// ManagementAppStoreID is the App Store ID of the management app (#4390).
// An account-driven enrolment profile for an iPhone or iPad names it as the
// required management app (RequiredAppIDForMDM), so the device shows the app
// before the profile installs, and an install command may then install it
// without asking the person. The setting only names the app; deploying it is a
// separate step.
// Read when an account-driven profile is issued (accountdriven.Handler). It
// ships empty: no app is named until an Owner enters its ID. Read it through
// ManagementAppStoreIDValue.
var ManagementAppStoreID = OptionalText(Shipped, Metadata{
	Key:         "mdm.managementApp.appStoreId",
	Group:       groupManagementApp,
	GroupLabel:  "Management app",
	Label:       "Management app App Store ID",
	Description: "The App Store ID of the management app, the number after \"id\" in its App Store link, such as 1234567890. An account-driven enrolment of an iPhone or iPad names this app as the required management app: the device shows it before enrolling, and BrewMDM may then install it with an install command without asking the person. Entering the ID does not install the app. Deploy it to devices separately, for example as a required app. It has no effect on Automated Device Enrollment, on a Mac, or on a device that is already enrolled: an enrolled device keeps the app it enrolled with. Leave empty to name no app.",
	Scope:       "Account-driven Device Enrollment and User Enrollment of an iPhone or iPad",
	Applies:     "The next account-driven enrolment profile. A device that is already enrolled is not changed.",
}, 10, managementAppStoreIDPattern.MatchString)

// ManagementAppStoreIDValue is the saved App Store ID as a number, zero when
// none is set. A source that cannot answer yields zero: the profile then names
// no app, and the person approves the app install on the device.
func ManagementAppStoreIDValue(ctx context.Context, source Source) int {
	id, err := strconv.ParseInt(ManagementAppStoreID.GetOrDefault(ctx, source), 10, 64)
	if err != nil || id < 1 {
		return 0
	}
	return int(id)
}

// homebrewInstallerPinPattern is "<version> <sha256> <size>": the release as
// Homebrew tags it, the lowercase SHA-256 of that release's Homebrew.pkg and
// its size in bytes, separated by single spaces.
var homebrewInstallerPinPattern = regexp.MustCompile(`^([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}) ([0-9a-f]{64}) ([1-9][0-9]{0,10})$`)

// HomebrewInstallerPin names the one official Homebrew installer release an
// Owner approves for delivery to Macs that have no Homebrew (#3418), the way
// Homebrew's own Mac admin guide asks: approve that release, then deliver it
// through the package delivery workflow. A Homebrew delivery must match it
// exactly, and the Mac checks the downloaded bytes against the digest before
// installing. Read by the agent package delivery (appinstall) when a Homebrew
// delivery is asked for and again when a held one is released. It ships
// empty: no release is approved until an Owner names one.
var HomebrewInstallerPin = OptionalText(Shipped, Metadata{
	Key:         "mdm.homebrewInstaller.pin",
	Group:       groupPackages,
	GroupLabel:  "Signed packages",
	Label:       "Approved Homebrew installer",
	Description: "The official Homebrew installer release that can be delivered to Macs without Homebrew: the release version, the SHA-256 of its Homebrew.pkg and its size in bytes, separated by spaces, as listed on Homebrew's release page (for example 1.2.3 followed by the 64-character digest and the size). BrewMDM delivers only that file from Homebrew's own release download, and each Mac checks the digest before installing. Leave empty to deliver no Homebrew installer.",
	Scope:       "Homebrew deliveries to every Mac",
	Applies:     "The next Homebrew delivery, including one still waiting for the preparation package.",
}, 96, ValidHomebrewInstallerPin)

// HomebrewPin is a parsed HomebrewInstallerPin value.
type HomebrewPin struct {
	Version string
	SHA256  [32]byte
	Size    int64
}

// ParseHomebrewInstallerPin reads a HomebrewInstallerPin value; ok is false
// for the empty value and for anything that is not a complete pin.
func ParseHomebrewInstallerPin(value string) (HomebrewPin, bool) {
	match := homebrewInstallerPinPattern.FindStringSubmatch(value)
	if match == nil {
		return HomebrewPin{}, false
	}
	size, err := strconv.ParseInt(match[3], 10, 64)
	if err != nil {
		return HomebrewPin{}, false
	}
	pin := HomebrewPin{Version: match[1], Size: size}
	if _, err := hex.Decode(pin.SHA256[:], []byte(match[2])); err != nil {
		return HomebrewPin{}, false
	}
	return pin, true
}

// ValidHomebrewInstallerPin is the setting's acceptance rule.
func ValidHomebrewInstallerPin(value string) bool {
	_, ok := ParseHomebrewInstallerPin(value)
	return ok
}

// PurchasingExpiryAlarmDays is how many days ahead the purchasing expiry sweep
// notifies for ending device warranties and leases (#2943). Read on every
// sweep pass.
var PurchasingExpiryAlarmDays = Integer(Shipped, Metadata{
	Key:         "notifications.purchasingExpiryAlarmDays",
	Group:       groupNotifications,
	GroupLabel:  "Notifications",
	Label:       "Warranty and lease expiry notice window (days)",
	Description: "How many days before a device's warranty end or lease end BrewMDM raises a warranty-ending or lease-ending notification. Each device, kind and end date notifies once; changing the end date arms a new notice.",
	Scope:       "Every active device with a warranty end or lease end date",
	Applies:     "At the next purchasing expiry sweep.",
}, "", 1, 365, 30)

const (
	freshMacPreparationSuffix    = ".homebrew-preparation"
	freshMacHomebrewIdentifier   = "sh.brew.homebrew"
	freshMacPackageMaxLength     = 2640
	freshMacPackageMaxURLBytes   = 2048
	freshMacPackageMaxFieldBytes = 255
	freshMacPackageMaxChunkBytes = math.MaxInt32
)

// FreshMacReleaseChannel chooses a stable production release of the agent and
// its matching preparation package for automatic fresh-Mac delivery.
var FreshMacReleaseChannel = Text(Shipped, Metadata{
	Key:         "mdm.freshMac.releaseChannel",
	Group:       groupPackages,
	GroupLabel:  "Signed packages",
	Label:       "Fresh-Mac release channel",
	Description: "Choose latest, latest -1 or latest -2. Automatic fresh-Mac delivery uses the matching signed preparation and agent packages from that public production release, once you approve the official Homebrew installer. A release without any files is skipped. A selected release without both packages and their digests starts no deliveries.",
	Scope:       "New automatic fresh-Mac sequences",
	Applies:     "At the next maintenance sweep. Existing requests keep their recorded release.",
}, len("latest -2"), func(value string) bool {
	return value == "latest" || value == "latest -1" || value == "latest -2"
}, "latest")

// FreshMacPreparationPackage is a saved pin for explicit preparation delivery
// from the device page, not the automatic release channel.
var FreshMacPreparationPackage = OptionalText(Shipped, Metadata{
	Key:         "mdm.freshMac.preparationPackage",
	Group:       groupPackages,
	GroupLabel:  "Signed packages",
	Label:       "Fresh-Mac preparation package",
	Description: "Optional saved pin for manual delivery: bundle identifier (ending .homebrew-preparation), version, lowercase SHA-256, size in bytes and public HTTPS URL, separated by single spaces. Do not use a URL with credentials, query parameters or fragments. Automatic deliveries use the Fresh-Mac release channel instead.",
	Scope:       "Explicit preparation deliveries from a Mac's Configuration tab",
	Applies:     "The next manual request using this saved pin.",
}, freshMacPackageMaxLength, ValidFreshMacPreparationPackage)

// FreshMacAgentPackage is a saved pin for explicit agent delivery from the
// device page, not the automatic release channel.
var FreshMacAgentPackage = OptionalText(Shipped, Metadata{
	Key:         "mdm.freshMac.agentPackage",
	Group:       groupPackages,
	GroupLabel:  "Signed packages",
	Label:       "Fresh-Mac BrewMDM agent package",
	Description: "Optional saved pin for manual delivery: bundle identifier, version, lowercase SHA-256, size in bytes and public HTTPS URL, separated by single spaces. Do not use a URL with credentials, query parameters or fragments. Automatic deliveries use the Fresh-Mac release channel instead.",
	Scope:       "Explicit agent deliveries from a Mac's Configuration tab",
	Applies:     "The next manual request using this saved pin.",
}, freshMacPackageMaxLength, ValidFreshMacAgentPackage)

// FreshMacPackagePin is a parsed FreshMacPreparationPackage or FreshMacAgentPackage value.
type FreshMacPackagePin struct {
	BundleIdentifier string
	Version          string
	SHA256           [32]byte
	Size             int64
	URL              string
}

var (
	freshMacSHA256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	freshMacSizePattern   = regexp.MustCompile(`^[1-9][0-9]{0,10}$`)
)

// ParseFreshMacPackagePin reads a FreshMacPreparationPackage (preparation=true)
// or FreshMacAgentPackage (preparation=false) setting value; ok is false for
// empty or incomplete values.
func ParseFreshMacPackagePin(value string, preparation bool) (FreshMacPackagePin, bool) {
	if value == "" || len(value) > freshMacPackageMaxLength {
		return FreshMacPackagePin{}, false
	}
	parts := strings.Split(value, " ")
	if len(parts) != 5 {
		return FreshMacPackagePin{}, false
	}
	bundle, version, digestText, sizeText, rawURL := parts[0], parts[1], parts[2], parts[3], parts[4]
	if len(bundle) == 0 || len(bundle) > freshMacPackageMaxFieldBytes || !managementAppBundle.MatchString(bundle) {
		return FreshMacPackagePin{}, false
	}
	isPreparation := len(bundle) > len(freshMacPreparationSuffix) && strings.HasSuffix(bundle, freshMacPreparationSuffix)
	if preparation && !isPreparation {
		return FreshMacPackagePin{}, false
	}
	if !preparation && (bundle == freshMacHomebrewIdentifier || isPreparation) {
		return FreshMacPackagePin{}, false
	}
	if !validVisibleASCIIField(version, freshMacPackageMaxFieldBytes) {
		return FreshMacPackagePin{}, false
	}
	if !freshMacSHA256Pattern.MatchString(digestText) {
		return FreshMacPackagePin{}, false
	}
	var digest [32]byte
	if _, err := hex.Decode(digest[:], []byte(digestText)); err != nil || digest == ([32]byte{}) {
		return FreshMacPackagePin{}, false
	}
	if !freshMacSizePattern.MatchString(sizeText) {
		return FreshMacPackagePin{}, false
	}
	size, err := strconv.ParseInt(sizeText, 10, 64)
	if err != nil || size <= 0 || size > freshMacPackageMaxChunkBytes {
		return FreshMacPackagePin{}, false
	}
	if !validFreshMacPackageURL(rawURL) {
		return FreshMacPackagePin{}, false
	}
	return FreshMacPackagePin{
		BundleIdentifier: bundle,
		Version:          version,
		SHA256:           digest,
		Size:             size,
		URL:              rawURL,
	}, true
}

func validVisibleASCIIField(value string, maxBytes int) bool {
	if len(value) == 0 || len(value) > maxBytes {
		return false
	}
	for i := range len(value) {
		if value[i] < '!' || value[i] > '~' {
			return false
		}
	}
	return true
}

func validFreshMacPackageURL(value string) bool {
	if len(value) == 0 || len(value) > freshMacPackageMaxURLBytes {
		return false
	}
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Hostname() != "" &&
		parsed.Opaque == "" && parsed.User == nil && parsed.Path != "" &&
		parsed.RawQuery == "" && !parsed.ForceQuery && parsed.Fragment == "" &&
		parsed.String() == value
}

// ValidFreshMacPreparationPackage is the acceptance rule for FreshMacPreparationPackage.
func ValidFreshMacPreparationPackage(value string) bool {
	_, ok := ParseFreshMacPackagePin(value, true)
	return ok
}

// ValidFreshMacAgentPackage is the acceptance rule for FreshMacAgentPackage.
func ValidFreshMacAgentPackage(value string) bool {
	_, ok := ParseFreshMacPackagePin(value, false)
	return ok
}
