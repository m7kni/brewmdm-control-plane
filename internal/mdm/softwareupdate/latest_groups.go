package softwareupdate

import (
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

// Why a device is held rather than placed in a hardware group. A held device is
// given no enforcement by this feature: the resolver never guesses its hardware
// or its OS line, and never falls back to the newest release overall.
const (
	// HeldUpdateIneligible: the device does not meet the iPhone/iPad enforcement requirements.
	HeldUpdateIneligible = "update-ineligible"
	// HeldHardwareUnknown: the device has not reported its software-update
	// device identifier, so what it can install is not known.
	HeldHardwareUnknown = "hardware-unknown"
	// HeldOSVersionUnknown: the intent excludes major upgrades, which keep a
	// device in the major version it runs, and the device has not reported a
	// usable OS version.
	HeldOSVersionUnknown = "os-version-unknown"
	// HeldHardwareUnlisted: no qualifying release in the catalogue (in the
	// device's major version when upgrades are excluded) lists this hardware.
	HeldHardwareUnlisted = "hardware-unlisted"
	// HeldTargetLowered: a stored group resolution above the version the
	// catalogue now offers this hardware still lists it (the release it was
	// enforced to has left the catalogue for it). Moving the device to the lower
	// version would drop the enforced deadline, so it is held on the target it
	// already has and given nothing new until it is offered that version or a
	// newer one again.
	HeldTargetLowered = "target-lowered"
)

// GroupHeldPriorUnpersisted is why a group has no enforcement: its deadline is not
// pinned. It applies only to a caller that does not store group resolutions
// (RoleLatestInput.StoredGroups is nil); a storing caller pins each group's
// deadline by saving its first resolution, see LatestGroupRecord. No stored prior is for its target version (only one prior is stored per
// role) and its new-target deadline, anchor plus delay, is already past, so
// resolving it would count the delay from today and slide its deadline forward on
// every daily run. The group is held with no enforcement until its own prior can
// be stored. A group whose deadline is still ahead resolves, because that deadline
// is a fixed value, and so does one with a stored prior for its version. This
// holds for a lone group and for a cohort with no stored prior at all.
const GroupHeldPriorUnpersisted = "group-prior-unpersisted"

// LatestDevice holds the reported hardware and OS version for release selection.
// Refusal is non-empty when this device cannot receive a new enforcement.
type LatestDevice struct {
	ID        string
	Hardware  string
	OSVersion string
	Refusal   string
}

// LatestGroup is the devices of one cohort that share the highest OS version
// their hardware can install, with the one enforcement resolved for them. Key
// is that version, normalized. Hardware lists the distinct device identifiers
// in the group. Every device of the cohort is in at most one group.
//
// HoldReason is empty unless the group was given no enforcement (see
// GroupHeldPriorUnpersisted); Resolution is then unresolved with no Effective.
//
// AheadDeviceIDs lists members whose reported OS version is newer than Key. They
// stay in the group (their hardware's newest release is Key, so the catalogue
// offers them nothing newer) and are not held or moved: the enforcement asks
// nothing of a device already past its target. The list is for the reader, since
// such a device may be running a release the catalogue no longer carries.
type LatestGroup struct {
	Key            string   `json:"key"`
	Hardware       []string `json:"hardware"`
	DeviceIDs      []string `json:"deviceIds"`
	AheadDeviceIDs []string `json:"aheadDeviceIds"`
	HoldReason     string   `json:"holdReason"`
	// Provisional is true when the group has no stored resolution and its
	// deadline is not otherwise pinned, so the deadline shown is counted from
	// today and would move if not stored. Resolving the cohorts stores it and
	// fixes the deadline; a stored or pinned group is never provisional.
	Provisional bool             `json:"provisional"`
	Resolution  LatestResolution `json:"resolution"`
}

// LatestHeldDevice is a device that no group could place, with the reason code
// (one of the Held constants) and a sentence for the reader.
type LatestHeldDevice struct {
	DeviceID string `json:"deviceId"`
	Hardware string `json:"hardware"`
	Reason   string `json:"reason"`
	Detail   string `json:"detail"`
}

// LatestGroupRecord is one hardware group's stored resolution: the cohort's
// accepted target for the group (its own prior, which pins its deadline), the
// hold it is waiting on and the extension last acknowledged for it. Key is the
// group's key, the normalized target version, and with the role it identifies
// the row.
//
// Hardware is the device identifiers the group covers. It keeps an identifier
// whose devices the catalogue now offers only a lower version (they are held as
// HeldTargetLowered), so they are never moved down. VacatedAt is set while no
// device of the cohort is in the group: the record is kept, never dropped, and
// is the group's prior again if devices return to it. A record is never used as
// the prior of another key: a different version is a retarget.
//
// ResolvedAt is when the accepted target or its deadline last changed.
type LatestGroupRecord struct {
	Key                   string         `json:"key"`
	Hardware              []string       `json:"hardware"`
	Accepted              ResolvedUpdate `json:"accepted"`
	ResolvedAt            time.Time      `json:"resolvedAt"`
	Hold                  *LatestHold    `json:"hold"`
	Acknowledged          *LatestHold    `json:"acknowledged"`
	VacatedAt             *time.Time     `json:"vacatedAt"`
	AcknowledgementReason string         `json:"-"`
	// DeviceIDs is the devices the record keeps: each stays until it is placed
	// in a group at or above Key, or leaves the cohort, so a device held for any
	// reason (unknown hardware included) is still caught by a later downward
	// move. Not part of the owner read (it can be as large as the cohort).
	DeviceIDs []string `json:"-"`
}

type latestGroupBuild struct {
	release  latestRelease
	hardware map[string]bool
	devices  []string
	ahead    []string
	// common is the builds every member's hardware is offered, the only builds
	// a pin may name for the whole group.
	common map[string]bool
}

// ResolveLatestGroups resolves one cohort against the hardware of its devices.
//
// Each device's candidate is the highest qualifying release (the same
// qualification as ResolveLatest) offered by a source that lists the device's
// hardware; with "exclude" it is restricted to the major version the device
// reports. Devices with the same candidate version form a group and each group
// is resolved exactly like a whole cohort, so a group's target is a release
// every one of its members can install, with its own deadline, prior and hold.
// A device is in one group or held, never both and never two groups.
//
// A group's release date is the latest of its members' (the release reaches the
// whole group only once it reaches each member) and its build list is the union
// of the members' builds, so a build is pinned only when every member shares it.
//
// The cohort result is: pending with nothing to enforce when there is no device
// or none could be placed; the group's own result when there is exactly one
// group and no held device; otherwise LatestGrouped with no Effective, because
// no single enforcement is right for the cohort.
//
// Priors are matched to groups without a stored group identity: a group's own
// prior is the one for exactly its target version, so a prior is never kept for
// hardware that cannot run it. The role stores a single prior, so a group with
// none of its own is not given a deadline that would move each day: it is held
// with no enforcement (GroupHeldPriorUnpersisted) unless its deadline is pinned,
// that is a prior for its version, or anchor plus delay still ahead (see
// deadlinePinned). That is one rule for every group, lone or not and with or
// without any stored prior. When the cohort is one group with no held device it is
// the whole cohort and the whole-cohort rules apply where the deadline is pinned,
// including keeping the highest prior when its release has left the catalogue
// (retained carries the stored deadline); a prior above the target whose release
// is still listed is not kept, because this group's hardware cannot install it.
// A group whose release the catalogue dropped while others remain is not
// retained; persisting a prior per group would fix it.
//
// With StoredGroups (a caller that stores group resolutions, even an empty list)
// a group's own prior is its stored record, whatever the other priors say, and a
// group with no record resolves as a new target: the caller stores that
// resolution, which pins its deadline from then on (re-resolution keeps it or
// holds an extension). A device whose hardware a record above its candidate
// still lists, in the same major version when upgrades are excluded, is held as
// HeldTargetLowered instead of being moved down.
func ResolveLatestGroups(catalogue Catalogue, now time.Time, input RoleLatestInput) (LatestResolution, []LatestGroup, []LatestHeldDevice, error) {
	resolution, groups, held, _, err := resolveLatestGroups(catalogue, now, input)
	return resolution, groups, held, err
}

// resolveLatestGroups is ResolveLatestGroups that also returns the group records
// a storing caller saves: one per current group with an enforcement of its own
// version, and every stored record, vacated or with retained hardware, so none
// is ever dropped. It is nil when input.StoredGroups is nil.
func resolveLatestGroups(catalogue Catalogue, now time.Time, input RoleLatestInput) (LatestResolution, []LatestGroup, []LatestHeldDevice, []LatestGroupRecord, error) {
	intent := input.Intent.Normalized()
	if err := intent.Validate(); err != nil {
		return LatestResolution{}, nil, nil, nil, err
	}
	if catalogue.ParserVersion != 1 || now.IsZero() || input.IntentSetAt.IsZero() {
		return LatestResolution{}, nil, nil, nil, ErrLatestCatalogue
	}
	priors := append([]ResolvedUpdate(nil), input.Priors...)
	if input.Prior != nil {
		priors = append(priors, *input.Prior)
	}
	for _, prior := range priors {
		if _, err := prior.Payload(); err != nil {
			return LatestResolution{}, nil, nil, nil, ErrLatestPriorUnreadable
		}
	}
	storing := input.StoredGroups != nil
	records, err := indexedGroupRecords(input.StoredGroups)
	if err != nil {
		return LatestResolution{}, nil, nil, nil, err
	}
	devices, err := orderedLatestDevices(input.Devices)
	if err != nil {
		return LatestResolution{}, nil, nil, nil, err
	}
	// retained[key] is the hardware a record keeps because its devices were held
	// as HeldTargetLowered against it.
	retained := map[string]map[string]bool{}
	today := latestDay(now)
	family := latestFamily(input.Role)
	exclude := intent.MajorUpgrades == MajorUpgradesExclude
	byHardware := map[string][]latestRelease{}
	builds := map[string]*latestGroupBuild{}
	held := []LatestHeldDevice{}
	for _, device := range devices {
		if device.Refusal != "" {
			held = append(held, LatestHeldDevice{DeviceID: device.ID, Hardware: device.Hardware, Reason: HeldUpdateIneligible, Detail: device.Refusal})
			continue
		}
		if device.Hardware == "" {
			held = append(held, LatestHeldDevice{DeviceID: device.ID, Reason: HeldHardwareUnknown, Detail: "the device has not reported its hardware, so what it can install is not known"})
			continue
		}
		line := ""
		if exclude {
			if !updateenforcement.ValidVersion(device.OSVersion) {
				held = append(held, LatestHeldDevice{DeviceID: device.ID, Hardware: device.Hardware, Reason: HeldOSVersionUnknown, Detail: "major upgrades are excluded and the device has not reported its OS version, so its major version is not known"})
				continue
			}
			line = versionMajor(device.OSVersion)
		}
		releases, cached := byHardware[device.Hardware]
		if !cached {
			releases = latestReleasesFor(catalogue, today, family, device.Hardware)
			byHardware[device.Hardware] = releases
		}
		best := highestRelease(releases, line)
		if best == nil {
			detail := "no qualifying release in the catalogue lists this hardware"
			if exclude {
				detail = fmt.Sprintf("no qualifying release in %s %s lists this hardware", family, line)
			}
			held = append(held, LatestHeldDevice{DeviceID: device.ID, Hardware: device.Hardware, Reason: HeldHardwareUnlisted, Detail: detail})
			continue
		}
		key := updateenforcement.NormalizedVersion(best.version)
		if above := recordsAbove(records, device, key, line); len(above) > 0 {
			for _, record := range above {
				if retained[record] == nil {
					retained[record] = map[string]bool{}
				}
				retained[record][device.Hardware] = true
			}
			held = append(held, LatestHeldDevice{DeviceID: device.ID, Hardware: device.Hardware, Reason: HeldTargetLowered, Detail: fmt.Sprintf("this hardware is in the stored %s group, but the catalogue now offers it only %s; it keeps its %s target and is not moved to a lower one", above[0], key, above[0])})
			continue
		}
		group := builds[key]
		if group == nil {
			group = &latestGroupBuild{release: latestRelease{version: best.version, builds: map[string]bool{}, posting: best.posting}, hardware: map[string]bool{}}
			builds[key] = group
		}
		for build := range best.builds {
			group.release.builds[build] = true
		}
		if group.common == nil {
			group.common = map[string]bool{}
			for build := range best.builds {
				group.common[build] = true
			}
		} else {
			for build := range group.common {
				if !best.builds[build] {
					delete(group.common, build)
				}
			}
		}
		if best.posting.After(group.release.posting) {
			group.release.posting = best.posting
		}
		group.hardware[device.Hardware] = true
		group.devices = append(group.devices, device.ID)
		if updateenforcement.ValidVersion(device.OSVersion) {
			if cmp, err := updateenforcement.CompareVersions(device.OSVersion, best.version); err == nil && cmp > 0 {
				group.ahead = append(group.ahead, device.ID)
			}
		}
	}
	keys := make([]string, 0, len(builds))
	for key := range builds {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		cmp, _ := updateenforcement.CompareVersions(builds[keys[i]].release.version, builds[keys[j]].release.version)
		return cmp > 0
	})
	groups := make([]LatestGroup, 0, len(keys))
	acknowledgements := acknowledgementList(input.Acknowledgement, input.Acknowledgements)
	lone := len(keys) == 1 && len(held) == 0
	for _, key := range keys {
		build := builds[key]
		var prior *ResolvedUpdate
		var err error
		if record, own := records[key]; own {
			// The group's own stored resolution is its prior and pins its deadline.
			accepted := record.Accepted
			prior = &accepted
		} else if lone {
			// The one group is the whole cohort: the whole-cohort rules apply
			// unchanged, so a prior is kept even when its release has left the
			// catalogue.
			prior, err = highestPrior(loneGroupPriors(priors, build.release.version, latestReleasesFor(catalogue, today, family, "")))
		} else {
			prior, err = groupPrior(priors, build.release.version)
		}
		if err != nil {
			return LatestResolution{}, nil, nil, nil, err
		}
		prior = withoutUninstallablePin(prior, build.release.version, build.common)
		holdReason := ""
		provisional := false
		var resolution LatestResolution
		// A storing caller pins the deadline by saving this resolution, so only a
		// caller that stores nothing must hold a group whose deadline would move.
		pinned, err := deadlinePinned(build.release, intent, now, input.IntentSetAt, prior)
		if err != nil {
			return LatestResolution{}, nil, nil, nil, err
		}
		if storing && !pinned {
			_, own := records[key]
			pinned, provisional = true, !own
		}
		if !pinned {
			holdReason = GroupHeldPriorUnpersisted
			resolution = LatestResolution{State: LatestUnresolved, Reason: fmt.Sprintf("the %s deadline is not pinned: no stored prior for this version and the delay has already passed, so a deadline counted from today would move forward every day; no enforcement until this group's own prior is stored", key)}
		} else {
			resolution, err = resolveSelected(build.release, intent, now, input.IntentSetAt, prior, acknowledgements)
			if err != nil {
				return LatestResolution{}, nil, nil, nil, err
			}
		}
		hardware := make([]string, 0, len(build.hardware))
		for id := range build.hardware {
			hardware = append(hardware, id)
		}
		sort.Strings(hardware)
		ahead := build.ahead
		if ahead == nil {
			ahead = []string{}
		}
		groups = append(groups, LatestGroup{Key: key, Hardware: hardware, DeviceIDs: build.devices, AheadDeviceIDs: ahead, HoldReason: holdReason, Provisional: provisional && resolution.State == LatestResolved, Resolution: resolution})
	}
	var next []LatestGroupRecord
	if storing {
		next = nextGroupRecords(records, groups, retained, devices, acknowledgements, now)
	}
	return cohortOfGroups(len(devices), groups, held), groups, held, next, nil
}

// indexedGroupRecords checks the stored group records and indexes them by key. A
// record is readable only when its key is its accepted version, normalized, its
// accepted target is a valid enforcement, and any hold is for that version and
// deadline; anything else refuses the cohort rather than guessing a prior.
func indexedGroupRecords(stored []LatestGroupRecord) (map[string]LatestGroupRecord, error) {
	records := make(map[string]LatestGroupRecord, len(stored))
	for _, record := range stored {
		if _, err := record.Accepted.Payload(); err != nil || record.Key != updateenforcement.NormalizedVersion(record.Accepted.ProductVersion) {
			return nil, ErrLatestPriorUnreadable
		}
		if _, dup := records[record.Key]; dup {
			return nil, ErrLatestPriorUnreadable
		}
		if record.Hold != nil && (record.Hold.Version != record.Key || record.Hold.BeforeDeadline != record.Accepted.Deadline || record.Hold.AfterDeadline <= record.Hold.BeforeDeadline) {
			return nil, ErrLatestPriorUnreadable
		}
		records[record.Key] = record
	}
	return records, nil
}

// recordsAbove lists, highest first, the keys of stored records above key that
// keep the device itself (by ID, in any major version line: the device was
// enforced to that target), or that list its hardware in the device's major
// version line when line is not empty (major upgrades excluded; one model can
// legitimately run two lines). Each is a target the device or its hardware was
// enforced to and the catalogue no longer offers it.
func recordsAbove(records map[string]LatestGroupRecord, device LatestDevice, key, line string) []string {
	var above []string
	for recordKey, record := range records {
		if cmp, err := updateenforcement.CompareVersions(recordKey, key); err != nil || cmp <= 0 {
			continue
		}
		member := slices.Contains(record.DeviceIDs, device.ID)
		sameHardware := slices.Contains(record.Hardware, device.Hardware) && (line == "" || versionMajor(recordKey) == line)
		if member || sameHardware {
			above = append(above, recordKey)
		}
	}
	sortKeysDescending(above)
	return above
}

// withoutUninstallablePin drops the build pin of a prior for the group's own
// version when that build is not among the builds every current member is
// offered (common): a member on hardware served by a sibling build joined, or
// revived a vacated record. The stored version and deadline are kept; only the pin goes, so the
// target is version-level and every member can install it (D216).
func withoutUninstallablePin(prior *ResolvedUpdate, version string, common map[string]bool) *ResolvedUpdate {
	if prior == nil || prior.TargetBuildVersion == nil || common[*prior.TargetBuildVersion] {
		return prior
	}
	if cmp, err := updateenforcement.CompareVersions(prior.ProductVersion, version); err != nil || cmp != 0 {
		return prior
	}
	kept := *prior
	kept.TargetBuildVersion = nil
	return &kept
}

func sortKeysDescending(keys []string) {
	sort.Slice(keys, func(i, j int) bool {
		cmp, _ := updateenforcement.CompareVersions(keys[i], keys[j])
		return cmp > 0
	})
}

// nextGroupRecords is the stored state after this resolution. A current group
// whose enforcement is a target of its own version (resolved, or held on its
// prior) is recorded: its accepted target, its pending hold, and the extension
// acknowledged for it (kept while the target and deadline stay the same). Its
// hardware is the group's plus any retained. Every other stored record is kept
// as it was, with only the hardware still retained for held devices, and marked
// vacated: nothing is dropped. The result is ordered by key, highest first.
func nextGroupRecords(records map[string]LatestGroupRecord, groups []LatestGroup, retained map[string]map[string]bool, devices []LatestDevice, acknowledgements []LatestAcknowledgement, now time.Time) []LatestGroupRecord {
	next := make([]LatestGroupRecord, 0, len(records)+len(groups))
	seen := map[string]bool{}
	present := make(map[string]bool, len(devices))
	for _, device := range devices {
		present[device.ID] = true
	}
	placed := map[string]string{}
	for _, group := range groups {
		for _, id := range group.DeviceIDs {
			placed[id] = group.Key
		}
	}
	// keptMembers is the record's devices still in the cohort and not placed at
	// or above its key (held for any reason, or placed lower, which recordsAbove
	// turns into a hold), plus the given current members.
	keptMembers := func(record LatestGroupRecord, current []string) []string {
		set := map[string]bool{}
		for _, id := range current {
			set[id] = true
		}
		for _, id := range record.DeviceIDs {
			if !present[id] {
				continue
			}
			if key, ok := placed[id]; ok {
				if cmp, err := updateenforcement.CompareVersions(key, record.Key); err == nil && cmp >= 0 {
					continue
				}
			}
			set[id] = true
		}
		return unionSorted(nil, set)
	}
	for _, group := range groups {
		record, had := records[group.Key]
		effective := group.Resolution.Effective
		own := effective != nil && updateenforcement.NormalizedVersion(effective.ProductVersion) == group.Key &&
			(group.Resolution.State == LatestResolved || group.Resolution.State == LatestHeld)
		if !own {
			if had {
				// Not re-resolved to a target of its own version: the record stands
				// as it was, and the group still has devices.
				seen[group.Key] = true
				record.Hardware = unionSorted(append(append([]string(nil), record.Hardware...), group.Hardware...), retained[group.Key])
				record.DeviceIDs = keptMembers(record, group.DeviceIDs)
				record.VacatedAt = nil
				next = append(next, record)
			}
			continue
		}
		seen[group.Key] = true
		if !had {
			record = LatestGroupRecord{Key: group.Key, ResolvedAt: now}
		}
		accepted := *effective
		switch {
		case !had || record.Accepted.Deadline != accepted.Deadline || updateenforcement.NormalizedVersion(record.Accepted.ProductVersion) != updateenforcement.NormalizedVersion(accepted.ProductVersion):
			record.ResolvedAt = now
			record.Acknowledged, record.AcknowledgementReason = nil, ""
			record.Accepted = accepted
		case !sameAccepted(record.Accepted, accepted) || !slices.Equal(record.Accepted.Builds, accepted.Builds):
			// Only the build evidence or pin changed (a pin dropped for a sibling
			// build): the deadline, its acceptance time and acknowledgement stand.
			record.Accepted = accepted
		}
		// Otherwise the accepted target is kept as first accepted, with its
		// anchor and release age, so an unchanged group is not rewritten daily.
		record.Hold = nil
		if hold := group.Resolution.Hold; group.Resolution.State == LatestHeld && hold != nil {
			pending := *hold
			record.Hold = &pending
		}
		if acknowledged := group.Resolution.Acknowledged; group.Resolution.State == LatestResolved && acknowledged != nil {
			covered := *acknowledged
			record.Acknowledged, record.AcknowledgementReason = &covered, acknowledgementReason(acknowledgements, covered)
		}
		record.Hardware = unionSorted(group.Hardware, retained[group.Key])
		record.DeviceIDs = keptMembers(record, group.DeviceIDs)
		record.VacatedAt = nil
		next = append(next, record)
	}
	for key, record := range records {
		if seen[key] {
			continue
		}
		kept := make([]string, 0, len(record.Hardware))
		for _, hardware := range record.Hardware {
			if retained[key][hardware] {
				kept = append(kept, hardware)
			}
		}
		record.Hardware = kept
		record.DeviceIDs = keptMembers(record, nil)
		if record.VacatedAt == nil {
			at := now
			record.VacatedAt = &at
		}
		next = append(next, record)
	}
	sort.Slice(next, func(i, j int) bool {
		cmp, _ := updateenforcement.CompareVersions(next[i].Key, next[j].Key)
		return cmp > 0
	})
	return next
}

// sameAccepted reports whether two accepted targets enforce the same thing: the
// same version, build pin and deadline (release age and anchor are evidence).
func sameAccepted(a, b ResolvedUpdate) bool {
	return updateenforcement.SameTarget(a.enforcement(), b.enforcement()) && a.Deadline == b.Deadline
}

func acknowledgementReason(acknowledgements []LatestAcknowledgement, hold LatestHold) string {
	for i := range acknowledgements {
		if acknowledgementCovers(&acknowledgements[i], hold) {
			return acknowledgements[i].Reason
		}
	}
	return ""
}

func unionSorted(values []string, more map[string]bool) []string {
	set := map[string]bool{}
	for _, value := range values {
		set[value] = true
	}
	for value := range more {
		set[value] = true
	}
	result := make([]string, 0, len(set))
	for value := range set {
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

// highestRelease is the highest OS version among the releases, in the major
// version line when it is not empty.
func highestRelease(releases []latestRelease, line string) *latestRelease {
	var best *latestRelease
	for _, release := range releases {
		if line != "" && versionMajor(release.version) != line {
			continue
		}
		if best != nil {
			if cmp, err := updateenforcement.CompareVersions(release.version, best.version); err != nil || cmp <= 0 {
				continue
			}
		}
		chosen := release
		best = &chosen
	}
	return best
}

// groupPrior is the group's own prior: the stored prior for exactly the group's
// target version. Only a prior for the same version can fix the group's deadline
// (anything else is a retarget or a prior the group's hardware cannot run), and
// matching by version needs no stored group identity.
func groupPrior(priors []ResolvedUpdate, candidate string) (*ResolvedUpdate, error) {
	var best *ResolvedUpdate
	for i := range priors {
		cmp, err := updateenforcement.CompareVersions(priors[i].ProductVersion, candidate)
		if err != nil {
			return nil, ErrLatestPriorUnreadable
		}
		if cmp != 0 {
			continue
		}
		best = &priors[i]
	}
	if best == nil {
		return nil, nil
	}
	kept := *best
	return &kept, nil
}

// loneGroupPriors are the priors the cohort that is one group may keep: those
// not above its target, and those above it whose release is no longer in the
// catalogue for any hardware (the whole-cohort "retained" case). A prior above
// the target whose release the catalogue still carries is one this group's
// hardware cannot install (the devices that could have left the cohort), so it
// is never kept for it.
func loneGroupPriors(priors []ResolvedUpdate, candidate string, available []latestRelease) []ResolvedUpdate {
	kept := make([]ResolvedUpdate, 0, len(priors))
	for _, prior := range priors {
		if cmp, err := updateenforcement.CompareVersions(prior.ProductVersion, candidate); err == nil && cmp > 0 && releaseListed(available, prior.ProductVersion) {
			continue
		}
		kept = append(kept, prior)
	}
	return kept
}

func releaseListed(releases []latestRelease, version string) bool {
	for _, release := range releases {
		if cmp, err := updateenforcement.CompareVersions(release.version, version); err == nil && cmp == 0 {
			return true
		}
	}
	return false
}

// highestPrior is the highest of the priors, for the cohort that is one group.
func highestPrior(priors []ResolvedUpdate) (*ResolvedUpdate, error) {
	var best *ResolvedUpdate
	for i := range priors {
		if best != nil {
			cmp, err := updateenforcement.CompareVersions(priors[i].ProductVersion, best.ProductVersion)
			if err != nil {
				return nil, ErrLatestPriorUnreadable
			}
			if cmp <= 0 {
				continue
			}
		}
		best = &priors[i]
	}
	if best == nil {
		return nil, nil
	}
	kept := *best
	return &kept, nil
}

// deadlinePinned reports whether the group's deadline is fixed, so that resolving
// it today cannot give a different answer tomorrow. It is pinned by a stored prior
// for its target version (or, for the lone group, a prior above it whose release
// has left the catalogue, which is retained with its stored deadline), or when the
// new-target deadline (anchor plus delay) is still ahead on every device clock and
// so is that fixed value. Otherwise the resolution would count the delay from
// today and the deadline would slide forward on every run.
func deadlinePinned(release latestRelease, intent LatestIntent, now, intentSetAt time.Time, prior *ResolvedUpdate) (bool, error) {
	if prior != nil {
		cmp, err := updateenforcement.CompareVersions(prior.ProductVersion, release.version)
		if err != nil {
			return false, ErrLatestPriorUnreadable
		}
		if cmp >= 0 {
			return true, nil
		}
	}
	return !newTargetDeadlinePast(release, intent, now, intentSetAt), nil
}

// newTargetDeadlinePast reports whether the group's deadline for a new target
// would be adjusted past: anchor plus delay is no longer ahead on every device,
// so the resolution counts from today and the deadline moves with the clock.
func newTargetDeadlinePast(release latestRelease, intent LatestIntent, now, intentSetAt time.Time) bool {
	_, pure := buildResolved(release, intent, latestDay(intentSetAt), now)
	return pure <= latestHorizon(now)
}

// orderedLatestDevices checks that every device is identified once, so none can
// be placed in two groups, and returns them by ID.
func orderedLatestDevices(devices []LatestDevice) ([]LatestDevice, error) {
	ordered := append([]LatestDevice(nil), devices...)
	seen := map[string]bool{}
	for _, device := range ordered {
		if device.ID == "" || seen[device.ID] {
			return nil, ErrLatestDeviceInvalid
		}
		seen[device.ID] = true
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ID < ordered[j].ID })
	return ordered, nil
}

// cohortOfGroups summarises the groups as the cohort's own result.
func cohortOfGroups(devices int, groups []LatestGroup, held []LatestHeldDevice) LatestResolution {
	switch {
	case devices == 0:
		return LatestResolution{State: LatestPending, Reason: "the cohort has no devices to resolve a target for"}
	case len(groups) == 0:
		return LatestResolution{State: LatestPending, Reason: fmt.Sprintf("no device in the cohort could be placed: %d held", len(held))}
	case len(groups) == 1 && len(held) == 0:
		return groups[0].Resolution
	}
	return LatestResolution{State: LatestGrouped, Reason: fmt.Sprintf("%d hardware groups, %d devices held; each group has its own target", len(groups), len(held))}
}
