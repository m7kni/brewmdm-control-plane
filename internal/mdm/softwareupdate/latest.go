package softwareupdate

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

// Apple's pinned schema has only softwareupdate.enforcement.specific, so an
// operator's "enforce the newest release, N days after it is posted or the
// policy is set" cannot be published as such. It is an intent held per device
// cohort and resolved, by the pure functions below, into the one
// specific enforcement that intent means today. Nothing here contacts a device
// or the database.
//
// Parity: the delay only decides the target enforcement date, never when the
// update is offered, so the newest qualifying release is the target at once.

var (
	ErrLatestIntentInvalid   = errors.New("invalid enforce-latest intent")
	ErrLatestCatalogue       = errors.New("invalid enforce-latest catalogue context")
	ErrLatestDuplicateRole   = errors.New("duplicate enforce-latest cohort")
	ErrLatestUnknownRole     = errors.New("unknown enforce-latest cohort")
	ErrLatestPriorUnreadable = errors.New("prior enforce-latest resolution cannot be read")
	ErrLatestMajorInvalid    = errors.New("invalid enforce-latest current major version")
	ErrLatestDeviceInvalid   = errors.New("invalid enforce-latest device")
	// ErrLatestDevicesRequired: a stored cohort is never re-resolved without its
	// device list, because the hardware-blind resolution could name a release
	// some member cannot install.
	ErrLatestDevicesRequired = errors.New("enforce-latest re-resolution requires the cohort's devices")

	latestDeadlineTimePattern = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$`)
)

// LatestIOSRole scopes an intent to supervised iPhone and iPad device enrolments.
// It is not a role that can be annotated onto an issued profile.
const LatestIOSRole = "ios"

// LatestRoles are the default cohorts. On Mac, an explicit device group can
// override the cohort selected by the issued profile.
var LatestRoles = []string{"laptop", "server", LatestIOSRole}

func latestFamily(role string) string {
	if role == LatestIOSRole {
		return "iOS"
	}
	return "macOS"
}

const (
	// MajorUpgradesExclude keeps "latest" inside the cohort's current major
	// version; a cohort opts out of new majors by stating it.
	MajorUpgradesExclude = "exclude"
	// MajorUpgradesInclude lets "latest" cross to a newer major version after
	// the delay; it is the default (owner decision, BMC-0440).
	MajorUpgradesInclude = "include"

	deviceLocalLayout = "2006-01-02T15:04:05"
	// A deadline is a device-local wall clock with no offset, and the furthest
	// ahead any device clock can be of UTC is +14 hours. A deadline at or before
	// UTC now plus this has passed on some device.
	maximumDeviceOffset = 14 * time.Hour
)

// LatestIntent is "enforce the newest release DelayDays after the later of its
// posting date and the day this intent was set". The deadline is that anchor
// plus DelayDays, at DeadlineTime device-local (hh:mm:ss). Neither has a
// default: the operator states both. MajorUpgrades is "include" (the default
// when empty) or "exclude".
type LatestIntent struct {
	DelayDays     int    `json:"delayDays"`
	DeadlineTime  string `json:"deadlineTime"`
	MajorUpgrades string `json:"majorUpgrades"`
}

// Normalized returns the intent with the MajorUpgrades default applied.
func (intent LatestIntent) Normalized() LatestIntent {
	if intent.MajorUpgrades == "" {
		intent.MajorUpgrades = MajorUpgradesInclude
	}
	return intent
}

// Validate bounds the delay by api/admin-api-limits.v1.json (0 through
// softwareUpdateLatestMaximumDelayDays) and requires a real wall-clock time and
// a known major-upgrade mode.
func (intent LatestIntent) Validate() error {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return err
	}
	mode := intent.Normalized().MajorUpgrades
	if intent.DelayDays < 0 || uint64(intent.DelayDays) > limits.SoftwareUpdateLatestMaximumDelayDays || !latestDeadlineTimePattern.MatchString(intent.DeadlineTime) ||
		(mode != MajorUpgradesExclude && mode != MajorUpgradesInclude) {
		return ErrLatestIntentInvalid
	}
	return nil
}

// ResolvedUpdate is a specific enforcement derived from the catalogue, with the
// evidence that produced it. Builds lists every ordinary catalogue build of the
// version; TargetBuildVersion pins one only when the catalogue has exactly one,
// because a build pin would exclude hardware served by a sibling build.
// AnchorDate is the date the delay was counted from.
type ResolvedUpdate struct {
	ProductVersion     string   `json:"productVersion"`
	Builds             []string `json:"builds"`
	TargetBuildVersion *string  `json:"targetBuildVersion"`
	PostingDate        string   `json:"postingDate"`
	AnchorDate         string   `json:"anchorDate"`
	DelayDays          int      `json:"delayDays"`
	ReleaseAgeDays     int      `json:"releaseAgeDays"`
	Deadline           string   `json:"deadline"`
}

func (update ResolvedUpdate) enforcement() updateenforcement.Enforcement {
	return updateenforcement.Enforcement{TargetOSVersion: update.ProductVersion, TargetBuildVersion: update.TargetBuildVersion, TargetLocalDateTime: update.Deadline}
}

// Payload is the enforcement.specific declaration payload for this target.
func (update ResolvedUpdate) Payload() ([]byte, error) {
	enforcement := update.enforcement()
	raw := map[string]string{"TargetOSVersion": enforcement.TargetOSVersion, "TargetLocalDateTime": enforcement.TargetLocalDateTime}
	if enforcement.TargetBuildVersion != nil {
		raw["TargetBuildVersion"] = *enforcement.TargetBuildVersion
	}
	payload, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	if _, err := updateenforcement.Parse(payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// LatestHold names the exact deadline extension a resolution would make. It has
// the shape of updateenforcement.Extension without an enrolment: the cohort
// level resolves before any device is chosen, and the per-enrolment hold still
// applies when the payload is published through a cohort workload revision.
type LatestHold struct {
	Version        string `json:"version"`
	BeforeDeadline string `json:"beforeDeadline"`
	AfterDeadline  string `json:"afterDeadline"`
}

// LatestAcknowledgement accepts exactly one LatestHold, with a reason. It never
// covers another version, another deadline pair or another cohort.
type LatestAcknowledgement struct {
	LatestHold
	Reason string `json:"reason"`
}

type LatestState string

const (
	// LatestResolved: Effective is the catalogue's target and may be published.
	LatestResolved LatestState = "resolved"
	// LatestHeld: the target would extend the prior deadline for the same OS
	// version and no matching acknowledgement was given; Effective is the prior.
	LatestHeld LatestState = "held"
	// LatestRetained: no release qualifies, or the only qualifying release is
	// older than the prior; Effective is the prior.
	LatestRetained LatestState = "retained"
	// LatestPending: nothing qualifies and nothing is enforced yet.
	LatestPending LatestState = "pending"
	// LatestUnresolved: not resolved at all, for example because the catalogue
	// is not current; Effective is the prior, if any.
	LatestUnresolved LatestState = "unresolved"
	// LatestGrouped: the cohort's devices were resolved by hardware (see Groups
	// on the role result), so the cohort has no single enforcement. Effective is
	// nil on purpose: a consumer that ignores the groups publishes nothing
	// rather than a target some member cannot install.
	LatestGrouped LatestState = "grouped"
)

// LatestResolution is the outcome for one cohort. Effective is the only
// enforcement the cohort may publish, so one cohort never yields two.
type LatestResolution struct {
	State        LatestState     `json:"state"`
	Reason       string          `json:"reason"`
	Effective    *ResolvedUpdate `json:"effective"`
	Candidate    *ResolvedUpdate `json:"candidate"`
	Hold         *LatestHold     `json:"hold"`
	Acknowledged *LatestHold     `json:"acknowledged"`
}

type LatestResolveInput struct {
	Intent    LatestIntent
	Catalogue Catalogue
	Now       time.Time
	// IntentSetAt is when the intent last changed its delay or time; the delay
	// is never counted from before it.
	IntentSetAt time.Time
	// CurrentMajor is the cohort's current OS version (any dotted version) or
	// its major number. With MajorUpgrades "exclude" it fixes the line "latest"
	// stays in; empty means the prior's line, and with neither nothing resolves.
	CurrentMajor string
	// Prior is the last accepted resolution for this cohort, if any.
	Prior           *ResolvedUpdate
	Acknowledgement *LatestAcknowledgement
	family          string // empty means macOS, the whole-cohort default
}

type latestRelease struct {
	version string
	builds  map[string]bool
	posting time.Time
}

// ResolveLatest is pure: the injected clock and catalogue decide everything.
//
// A release qualifies when it is an ordinary (non-supplemental) release for the cohort's OS
// posted in the public or managed set and inside its availability window, and,
// unless the intent includes major upgrades, in the cohort's current major
// version. The target is the highest qualifying OS version, at once: the delay
// moves the deadline, not the offer.
//
// The deadline is anchor + DelayDays at DeadlineTime, where the anchor is the
// later of the release's earliest posting date (any build, any public or
// managed source) and the day the intent was set. A new target is never given a
// deadline that has already passed on any device clock: when it would be, the
// anchor becomes the resolution day, and if that is still not ahead the
// deadline moves forward whole days until it is.
//
// Against a prior resolution the target never moves to a lower OS version, and
// the same OS version never gets a later deadline without a matching
// acknowledgement (updateenforcement.Check decides; a different OS version is a
// retarget, never an extension). The same version keeps its deadline when
// recomputing would only move it into the past.
func ResolveLatest(in LatestResolveInput) (LatestResolution, error) {
	intent := in.Intent.Normalized()
	if err := intent.Validate(); err != nil {
		return LatestResolution{}, err
	}
	if in.Catalogue.ParserVersion != 1 || in.Now.IsZero() || in.IntentSetAt.IsZero() {
		return LatestResolution{}, ErrLatestCatalogue
	}
	if in.Prior != nil {
		if _, err := in.Prior.Payload(); err != nil {
			return LatestResolution{}, ErrLatestPriorUnreadable
		}
	}
	line, err := latestLine(intent, in.CurrentMajor, in.Prior)
	if err != nil {
		return LatestResolution{}, err
	}
	today := latestDay(in.Now)
	var best *latestRelease
	unknownLine := intent.MajorUpgrades == MajorUpgradesExclude && line == ""
	if !unknownLine {
		family := in.family
		if family == "" {
			family = "macOS"
		}
		best = highestRelease(latestReleasesFor(in.Catalogue, today, family, ""), line)
	}
	if best == nil {
		reason := "no qualifying release is in the catalogue"
		if unknownLine {
			reason = "the cohort's current major version is unknown; supply it or include major upgrades"
		}
		if in.Prior != nil {
			kept := *in.Prior
			return LatestResolution{State: LatestRetained, Reason: reason + "; the prior target is kept", Effective: &kept}, nil
		}
		return LatestResolution{State: LatestPending, Reason: reason}, nil
	}
	return resolveSelected(*best, intent, in.Now, in.IntentSetAt, in.Prior, acknowledgementList(in.Acknowledgement, nil))
}

// acknowledgementList is the acknowledgements a resolution may be released by:
// the single legacy one and any further ones.
func acknowledgementList(single *LatestAcknowledgement, more []LatestAcknowledgement) []LatestAcknowledgement {
	var all []LatestAcknowledgement
	if single != nil {
		all = append(all, *single)
	}
	return append(all, more...)
}

// resolveSelected turns the chosen release into the cohort's (or hardware
// group's) outcome against its prior: the deadline rules, the no-regress guard
// and the exact-acknowledgement hold. It is shared by the whole-cohort and the
// per-hardware-group resolutions so both obey the same rules.
func resolveSelected(best latestRelease, intent LatestIntent, now, intentSetAt time.Time, prior *ResolvedUpdate, acknowledgements []LatestAcknowledgement) (LatestResolution, error) {
	candidate, pure := buildResolved(best, intent, latestDay(intentSetAt), now)
	if prior == nil {
		return LatestResolution{State: LatestResolved, Reason: "resolved from the catalogue", Effective: &candidate, Candidate: &candidate}, nil
	}
	kept := *prior
	cmp, err := updateenforcement.CompareVersions(candidate.ProductVersion, kept.ProductVersion)
	if err != nil {
		return LatestResolution{}, ErrLatestPriorUnreadable
	}
	if cmp < 0 {
		return LatestResolution{State: LatestRetained, Reason: "the catalogue now qualifies only an older release; the prior target is kept", Effective: &kept, Candidate: &candidate}, nil
	}
	if cmp == 0 && pure <= kept.Deadline && pure <= latestHorizon(now) {
		// Same OS version, and recomputing would only move its deadline into the
		// past: the existing deadline stands.
		candidate.Deadline, candidate.AnchorDate = kept.Deadline, kept.AnchorDate
	}
	priorEnforcement, nextEnforcement := kept.enforcement(), candidate.enforcement()
	if updateenforcement.Check(&priorEnforcement, &nextEnforcement) != updateenforcement.Extended {
		return LatestResolution{State: LatestResolved, Reason: "re-resolved from the catalogue", Effective: &candidate, Candidate: &candidate}, nil
	}
	hold := LatestHold{Version: updateenforcement.NormalizedVersion(kept.ProductVersion), BeforeDeadline: kept.Deadline, AfterDeadline: candidate.Deadline}
	for i := range acknowledgements {
		if acknowledgementCovers(&acknowledgements[i], hold) {
			covered := hold
			return LatestResolution{State: LatestResolved, Reason: "deadline extension acknowledged", Effective: &candidate, Candidate: &candidate, Hold: &hold, Acknowledged: &covered}, nil
		}
	}
	return LatestResolution{State: LatestHeld, Reason: "the target would extend an existing deadline; acknowledge it exactly or keep the prior", Effective: &kept, Candidate: &candidate, Hold: &hold}, nil
}

// latestLine is the major number "latest" stays in, or "" when it may cross
// majors. An excluded line with no source is also "" and the caller treats it
// as unknown through unknownLine.
func latestLine(intent LatestIntent, current string, prior *ResolvedUpdate) (string, error) {
	if intent.MajorUpgrades == MajorUpgradesInclude {
		return "", nil
	}
	source := current
	if source == "" && prior != nil {
		source = prior.ProductVersion
	}
	if source == "" {
		return "", nil
	}
	if !updateenforcement.ValidVersion(source) {
		return "", ErrLatestMajorInvalid
	}
	return versionMajor(source), nil
}

func versionMajor(version string) string {
	return strings.SplitN(version, ".", 2)[0]
}

func acknowledgementCovers(ack *LatestAcknowledgement, hold LatestHold) bool {
	if ack == nil || ack.LatestHold != hold || strings.TrimSpace(ack.Reason) == "" || !utf8.ValidString(ack.Reason) {
		return false
	}
	limits, err := adminapi.CohortLimitsV1()
	return err == nil && uint64(len(ack.Reason)) <= limits.ReasonUTF8Bytes
}

func latestDay(at time.Time) time.Time {
	utc := at.UTC()
	return time.Date(utc.Year(), utc.Month(), utc.Day(), 0, 0, 0, 0, time.UTC)
}

// latestHorizon is the device-local literal that is still ahead on every device.
func latestHorizon(now time.Time) string {
	return now.UTC().Add(maximumDeviceOffset).Format(deviceLocalLayout)
}

// buildResolved returns the candidate with its new-target deadline, and the
// pure deadline (anchor + delay with no past adjustment) that a same-version
// re-resolution compares with the prior.
func buildResolved(release latestRelease, intent LatestIntent, setDay time.Time, now time.Time) (ResolvedUpdate, string) {
	builds := make([]string, 0, len(release.builds))
	for build := range release.builds {
		builds = append(builds, build)
	}
	sort.Strings(builds)
	var pinned *string
	if len(builds) == 1 {
		only := builds[0]
		pinned = &only
	}
	today := latestDay(now)
	anchor := release.posting
	if setDay.After(anchor) {
		anchor = setDay
	}
	deadlineAt := func(day time.Time) string {
		return day.AddDate(0, 0, intent.DelayDays).Format("2006-01-02") + "T" + intent.DeadlineTime
	}
	pure := deadlineAt(anchor)
	deadline, horizon := pure, latestHorizon(now)
	if deadline <= horizon {
		anchor = today
		deadline = deadlineAt(anchor)
		for step := 0; deadline <= horizon && step < 4; step++ {
			day, _ := time.Parse("2006-01-02", deadline[:10])
			deadline = day.AddDate(0, 0, 1).Format("2006-01-02") + "T" + intent.DeadlineTime
		}
	}
	return ResolvedUpdate{
		ProductVersion:     release.version,
		Builds:             builds,
		TargetBuildVersion: pinned,
		PostingDate:        release.posting.Format("2006-01-02"),
		AnchorDate:         anchor.Format("2006-01-02"),
		DelayDays:          intent.DelayDays,
		ReleaseAgeDays:     int(today.Sub(release.posting) / (24 * time.Hour)),
		Deadline:           deadline,
	}, pure
}

// latestReleasesFor groups ordinary releases of one OS family by normalized OS
// version. It takes the earliest public or managed posting among the builds
// currently offered to the given SupportedDevices identifier. An empty
// hardware identifier considers all devices of the family.
func latestReleasesFor(catalogue Catalogue, today time.Time, family, hardware string) []latestRelease {
	byVersion := map[string]*latestRelease{}
	order := []string{}
	for _, release := range catalogue.Releases {
		if release.OSFamily != family || release.ProductVersionExtra != nil || release.PrerequisiteBuild != nil || !updateenforcement.ValidVersion(release.ProductVersion) || !updateenforcement.ValidBuild(release.Build) {
			continue
		}
		var posting time.Time
		for _, source := range release.Sources {
			if source.SourceSet != "public" && source.SourceSet != "managed" {
				continue
			}
			if hardware != "" && !slices.Contains(source.SupportedDevices, hardware) {
				continue
			}
			posted, errPosted := parseDate(source.PostingDate)
			expires, errExpires := parseDate(source.ExpirationDate)
			if errPosted != nil || errExpires != nil || today.Before(posted) || !today.Before(expires) {
				continue
			}
			if posting.IsZero() || posted.Before(posting) {
				posting = posted
			}
		}
		if posting.IsZero() {
			continue
		}
		key := updateenforcement.NormalizedVersion(release.ProductVersion)
		entry := byVersion[key]
		if entry == nil {
			entry = &latestRelease{version: release.ProductVersion, builds: map[string]bool{}, posting: posting}
			byVersion[key] = entry
			order = append(order, key)
		}
		entry.builds[release.Build] = true
		if posting.Before(entry.posting) {
			entry.posting = posting
		}
	}
	result := make([]latestRelease, 0, len(order))
	for _, key := range order {
		result = append(result, *byVersion[key])
	}
	return result
}

// IOSLatestTargetOffered checks that the stored enforcement can still be offered
// to the device's current reported model. A version-only target can match any
// ordinary build on that model; a build pin must itself be available.
func IOSLatestTargetOffered(catalogue Catalogue, now time.Time, hardware string, target updateenforcement.Enforcement) bool {
	if hardware == "" {
		return false
	}
	for _, release := range latestReleasesFor(catalogue, latestDay(now), "iOS", hardware) {
		if updateenforcement.NormalizedVersion(release.version) == updateenforcement.NormalizedVersion(target.TargetOSVersion) {
			return target.TargetBuildVersion == nil || release.builds[*target.TargetBuildVersion]
		}
	}
	return false
}

// RoleLatestInput is one cohort's stored intent and last accepted resolution.
//
// Devices makes the resolution hardware-aware: it lists the cohort's enrolled
// devices and the cohort then resolves one enforcement per hardware group (see
// ResolveLatestGroups). A nil Devices is the whole-cohort resolution that
// looks at no hardware at all; only a caller with no device list may use it,
// and its Effective must never be published to a cohort that has devices.
// An empty, non-nil Devices is a cohort with no devices and resolves nothing.
//
// With Devices, Priors and Acknowledgements carry every accepted target and
// acknowledgement of the cohort (Prior and Acknowledgement are counted among
// them); each group picks its own, see groupPrior. CurrentMajor is not used:
// "exclude" keeps each device in the major version it reports.
//
// StoredGroups is the cohort's stored group resolutions. A caller that stores
// them passes the list, empty when there are none yet; each group then takes its
// own record as its prior and a group without one resolves so that the caller
// can store it (see ResolveLatestGroups). nil is a caller that stores no group
// resolution: a group whose deadline is not otherwise pinned is then held
// (GroupHeldPriorUnpersisted).
type RoleLatestInput struct {
	Role             string
	Intent           LatestIntent
	IntentSetAt      time.Time
	CurrentMajor     string
	Prior            *ResolvedUpdate
	Acknowledgement  *LatestAcknowledgement
	Devices          []LatestDevice
	Priors           []ResolvedUpdate
	Acknowledgements []LatestAcknowledgement
	StoredGroups     []LatestGroupRecord
}

// RoleLatestResolution is one cohort's result. A cohort whose own inputs cannot
// be resolved carries Error and the others are unaffected. Groups and
// HeldDevices are always lists, empty unless the cohort was resolved with
// Devices.
type RoleLatestResolution struct {
	Role        string             `json:"role"`
	Intent      LatestIntent       `json:"intent"`
	Resolution  LatestResolution   `json:"resolution"`
	Groups      []LatestGroup      `json:"groups"`
	HeldDevices []LatestHeldDevice `json:"heldDevices"`
	Error       string             `json:"error"`
	// Records is the group records a storing caller saves (input StoredGroups
	// non-nil and no Error); nil otherwise. It is not part of the wire result:
	// the owner read shows what is stored.
	Records []LatestGroupRecord `json:"-"`
}

// unresolvedPrior is the target an unresolved cohort still shows: the role's
// stored prior, unless the cohort has a device list. The stored prior is one
// target for the whole role, hardware-blind, so beside devices that may not run
// it, it is never shown or published as the cohort's enforcement.
func unresolvedPrior(input RoleLatestInput) *ResolvedUpdate {
	if input.Devices != nil {
		return nil
	}
	return input.Prior
}

// ResolveLatestRoles resolves every cohort on its own against one catalogue and
// clock. A role appears at most once. Without Devices a role yields at most one
// enforcement; with Devices it yields one per hardware group and each device is
// in exactly one group or held, so no device can receive two enforcements from
// this feature: laptops and servers may land on the same OS version with
// different deadlines because no device is in both. One cohort's invalid
// input is reported on that cohort only. An unknown or repeated role is a
// structural error for the whole call.
func ResolveLatestRoles(catalogue Catalogue, now time.Time, inputs []RoleLatestInput) ([]RoleLatestResolution, error) {
	seen := map[string]bool{}
	for _, input := range inputs {
		if !ValidLatestScope(input.Role) || (LatestDeviceGroup(input.Role) && input.Devices == nil) {
			return nil, fmt.Errorf("%w: %q", ErrLatestUnknownRole, input.Role)
		}
		if seen[input.Role] {
			return nil, fmt.Errorf("%w: %q", ErrLatestDuplicateRole, input.Role)
		}
		seen[input.Role] = true
	}
	result := make([]RoleLatestResolution, 0, len(inputs))
	for _, input := range inputs {
		item := RoleLatestResolution{Role: input.Role, Intent: input.Intent.Normalized(), Groups: []LatestGroup{}, HeldDevices: []LatestHeldDevice{}}
		var err error
		if input.Devices != nil {
			item.Resolution, item.Groups, item.HeldDevices, item.Records, err = resolveLatestGroups(catalogue, now, input)
		} else {
			item.Resolution, err = ResolveLatest(LatestResolveInput{Intent: input.Intent, Catalogue: catalogue, Now: now, IntentSetAt: input.IntentSetAt, CurrentMajor: input.CurrentMajor, Prior: input.Prior, Acknowledgement: input.Acknowledgement, family: latestFamily(input.Role)})
		}
		if err != nil {
			item.Resolution = LatestResolution{State: LatestUnresolved, Reason: "this cohort's intent could not be resolved", Effective: unresolvedPrior(input)}
			item.Groups, item.HeldDevices, item.Records = []LatestGroup{}, []LatestHeldDevice{}, nil
			item.Error = err.Error()
		}
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Role < result[j].Role })
	return result, nil
}
