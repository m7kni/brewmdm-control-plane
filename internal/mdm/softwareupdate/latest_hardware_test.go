package softwareupdate

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

// canInstall reports whether some available release of exactly this OS version
// lists the hardware.
func canInstall(catalogue Catalogue, hardware, version string, now time.Time) bool {
	for _, release := range catalogue.Releases {
		cmp, err := updateenforcement.CompareVersions(release.ProductVersion, version)
		if err == nil && cmp == 0 && release.ProductVersionExtra == nil && releaseAvailable(release, hardware, now) {
			return true
		}
	}
	return false
}

// A cohort-level enforcement is one every member can install. The recorded
// catalogue's 27.0.1 leaves out J152FAP, which stops at 26.7.1: a cohort holding
// both must never be handed 27.0.1 as one enforcement.
func TestCohortEnforcementNeverTargetsAVersionAMemberCannotInstall(t *testing.T) {
	in := previewInput(t,
		DeviceInput{ID: "laptop-new", Name: "New", Role: "laptop", Facts: updateFacts("26.6.2", "25G83", "J274AP")},
		DeviceInput{ID: "laptop-old", Name: "Old", Role: "laptop", Facts: updateFacts("26.6.2", "25G83", "J152FAP")},
	)
	in.Now = utcDay("2026-09-30")
	in.Latest = []RoleLatestInput{{Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo}}
	catalogue := recordedCatalogue(t)
	if !canInstall(catalogue, "J274AP", "27.0.1", in.Now) || canInstall(catalogue, "J152FAP", "27.0.1", in.Now) || !canInstall(catalogue, "J152FAP", "26.7.1", in.Now) {
		t.Fatal("the recorded catalogue no longer has a line that stops short of 27.0.1")
	}
	laptop := BuildPreview(in).Latest[0].Resolution
	if laptop.Effective == nil {
		return
	}
	for _, hardware := range []string{"J274AP", "J152FAP"} {
		if !canInstall(catalogue, hardware, laptop.Effective.ProductVersion, in.Now) {
			t.Fatalf("the cohort enforcement %s cannot be installed by %s", laptop.Effective.ProductVersion, hardware)
		}
	}
}

// hardwareRelease is an ordinary release whose public source lists exactly the given hardware.
func hardwareRelease(version, build, posting string, hardware ...string) Release {
	release := ordinaryRelease(version, build, posting)
	release.Sources[0].SupportedDevices = hardware
	return release
}

// A fleet in three lines: OLD stops at 26.7.1, MID runs both 26.7.1 and 27.x, NEW only 27.x.
func mixedCatalogue() Catalogue {
	return catalogueOf(
		hardwareRelease("26.7.1", "25G241", "2026-09-01", "OLD1", "OLD2", "MID"),
		hardwareRelease("27.0", "26A428", "2026-09-14", "MID", "NEW"),
		hardwareRelease("27.0.1", "26A434", "2026-09-28", "MID", "NEW"),
	)
}

func groupResolutions(t *testing.T, catalogue Catalogue, now time.Time, input RoleLatestInput) ([]LatestGroup, []LatestHeldDevice, LatestResolution) {
	t.Helper()
	if input.IntentSetAt.IsZero() {
		// A fresh intent: every group's delay is still ahead, so each deadline is pinned.
		input.IntentSetAt = latestDay(now)
	}
	cohort, groups, held, err := ResolveLatestGroups(catalogue, now, input)
	if err != nil {
		t.Fatalf("ResolveLatestGroups() error = %v", err)
	}
	return groups, held, cohort
}

func groupByKey(t *testing.T, groups []LatestGroup, key string) LatestGroup {
	t.Helper()
	for _, group := range groups {
		if group.Key == key {
			return group
		}
	}
	t.Fatalf("no group %q in %+v", key, groups)
	return LatestGroup{}
}

// requirePartition checks that every device is in exactly one group or held,
// and that every group's target can be installed by all of its hardware.
func requirePartition(t *testing.T, catalogue Catalogue, now time.Time, devices []LatestDevice, groups []LatestGroup, held []LatestHeldDevice) {
	t.Helper()
	placed := map[string]int{}
	keys := map[string]bool{}
	for _, group := range groups {
		if keys[group.Key] || group.Resolution.Effective == nil {
			t.Fatalf("group %q is repeated or has no enforcement: %+v", group.Key, group)
		}
		keys[group.Key] = true
		for _, id := range group.DeviceIDs {
			placed[id]++
		}
		for _, hardware := range group.Hardware {
			for _, update := range []*ResolvedUpdate{group.Resolution.Effective, group.Resolution.Candidate} {
				if update != nil && !canInstall(catalogue, hardware, update.ProductVersion, now) {
					t.Fatalf("group %q target %s cannot be installed by %s", group.Key, update.ProductVersion, hardware)
				}
			}
		}
	}
	for _, device := range held {
		placed[device.DeviceID]++
	}
	for _, device := range devices {
		if placed[device.ID] != 1 {
			t.Fatalf("device %s is placed %d times", device.ID, placed[device.ID])
		}
	}
	if len(placed) != len(devices) {
		t.Fatalf("placed %d devices, want %d", len(placed), len(devices))
	}
}

func TestResolveLatestGroupsGivesEachHardwareLineItsOwnEnforcement(t *testing.T) {
	catalogue := mixedCatalogue()
	devices := []LatestDevice{
		{ID: "d-old1", Hardware: "OLD1", OSVersion: "26.6"}, {ID: "d-old2", Hardware: "OLD2", OSVersion: "26.6"},
		{ID: "d-mid", Hardware: "MID", OSVersion: "26.6"}, {ID: "d-new", Hardware: "NEW", OSVersion: "27.0"},
		{ID: "d-unknown", OSVersion: "26.6"}, {ID: "d-ghost", Hardware: "GHOST", OSVersion: "26.6"},
	}
	now := utcDay("2026-09-30")
	groups, held, cohort := groupResolutions(t, catalogue, now, RoleLatestInput{Role: "server", Intent: serverIntent, Devices: devices})
	requirePartition(t, catalogue, now, devices, groups, held)
	if len(groups) != 2 || groups[0].Key != "27.0.1" || groups[1].Key != "26.7.1" {
		t.Fatalf("groups = %+v", groups)
	}
	newest, oldest := groupByKey(t, groups, "27.0.1"), groupByKey(t, groups, "26.7.1")
	if !reflect.DeepEqual(newest.DeviceIDs, []string{"d-mid", "d-new"}) || !reflect.DeepEqual(newest.Hardware, []string{"MID", "NEW"}) || !reflect.DeepEqual(oldest.DeviceIDs, []string{"d-old1", "d-old2"}) || !reflect.DeepEqual(oldest.Hardware, []string{"OLD1", "OLD2"}) {
		t.Fatalf("membership: %+v %+v", newest, oldest)
	}
	// Each group is resolved as a cohort of its own: its release date, its deadline
	// (the intent was set today, so both are counted from today).
	requireEffective(t, newest.Resolution, LatestResolved, "27.0.1", "2026-10-10T03:00:00")
	requireEffective(t, oldest.Resolution, LatestResolved, "26.7.1", "2026-10-10T03:00:00")
	if newest.Resolution.Effective.PostingDate != "2026-09-28" || oldest.Resolution.Effective.PostingDate != "2026-09-01" {
		t.Fatalf("release dates: %+v %+v", newest.Resolution.Effective, oldest.Resolution.Effective)
	}
	// No single enforcement is right for the cohort, so it names none.
	if cohort.State != LatestGrouped || cohort.Effective != nil || cohort.Candidate != nil {
		t.Fatalf("cohort = %+v", cohort)
	}
	reasons := map[string]string{}
	for _, device := range held {
		reasons[device.DeviceID] = device.Reason
		if device.Detail == "" {
			t.Fatalf("held device without a reason sentence: %+v", device)
		}
	}
	if len(held) != 2 || reasons["d-unknown"] != HeldHardwareUnknown || reasons["d-ghost"] != HeldHardwareUnlisted {
		t.Fatalf("held = %+v", held)
	}
}

func TestResolveLatestGroupsExcludeKeepsEachDeviceInItsOwnMajorVersion(t *testing.T) {
	catalogue := mixedCatalogue()
	exclude := LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesExclude}
	devices := []LatestDevice{
		{ID: "d-a", Hardware: "MID", OSVersion: "26.6.2"}, {ID: "d-b", Hardware: "MID", OSVersion: "27.0"},
		{ID: "d-c", Hardware: "OLD1", OSVersion: "26.5"},
		{ID: "d-nover", Hardware: "NEW"}, {ID: "d-bad", Hardware: "NEW", OSVersion: "twenty-six"},
		{ID: "d-stuck", Hardware: "NEW", OSVersion: "26.1"},
	}
	now := utcDay("2026-09-30")
	groups, held, _ := groupResolutions(t, catalogue, now, RoleLatestInput{Role: "laptop", Intent: exclude, Devices: devices})
	requirePartition(t, catalogue, now, devices, groups, held)
	if len(groups) != 2 || !reflect.DeepEqual(groupByKey(t, groups, "27.0.1").DeviceIDs, []string{"d-b"}) || !reflect.DeepEqual(groupByKey(t, groups, "26.7.1").DeviceIDs, []string{"d-a", "d-c"}) {
		t.Fatalf("groups = %+v", groups)
	}
	reasons := map[string]string{}
	for _, device := range held {
		reasons[device.DeviceID] = device.Reason
	}
	// A device with no usable OS version is not put in a line on a guess; one whose
	// own major version has no release for its hardware is held, not moved to 27.
	if len(held) != 3 || reasons["d-nover"] != HeldOSVersionUnknown || reasons["d-bad"] != HeldOSVersionUnknown || reasons["d-stuck"] != HeldHardwareUnlisted {
		t.Fatalf("held = %+v", held)
	}
	// The same devices with upgrades included need no OS version, and every device goes to its ceiling.
	groups, held, _ = groupResolutions(t, catalogue, now, RoleLatestInput{Role: "laptop", Intent: laptopIntent, Devices: devices})
	requirePartition(t, catalogue, now, devices, groups, held)
	if len(held) != 0 || !reflect.DeepEqual(groupByKey(t, groups, "27.0.1").DeviceIDs, []string{"d-a", "d-b", "d-bad", "d-nover", "d-stuck"}) {
		t.Fatalf("include groups = %+v held = %+v", groups, held)
	}
}

// A device whose hardware is unknown is held. It is never given the newest
// release overall, however many other devices could run it.
func TestResolveLatestGroupsNeverGuessesUnknownHardware(t *testing.T) {
	catalogue := mixedCatalogue()
	now := utcDay("2026-09-30")
	devices := []LatestDevice{{ID: "d-mid", Hardware: "MID", OSVersion: "26.6"}, {ID: "d-unknown", OSVersion: "26.6"}}
	groups, held, cohort := groupResolutions(t, catalogue, now, RoleLatestInput{Role: "laptop", Intent: laptopIntent, Devices: devices})
	requirePartition(t, catalogue, now, devices, groups, held)
	if len(groups) != 1 || !reflect.DeepEqual(groups[0].DeviceIDs, []string{"d-mid"}) || len(held) != 1 || held[0].DeviceID != "d-unknown" || held[0].Reason != HeldHardwareUnknown || held[0].Hardware != "" {
		t.Fatalf("groups = %+v held = %+v", groups, held)
	}
	// With a held device the lone group's target is not the cohort's.
	if cohort.State != LatestGrouped || cohort.Effective != nil {
		t.Fatalf("cohort = %+v", cohort)
	}
	// A cohort of only unknown hardware has nothing to enforce.
	groups, held, cohort = groupResolutions(t, catalogue, now, RoleLatestInput{Role: "laptop", Intent: laptopIntent, Devices: []LatestDevice{{ID: "d-1"}, {ID: "d-2"}}})
	if len(groups) != 0 || len(held) != 2 || cohort.State != LatestPending || cohort.Effective != nil || cohort.Candidate != nil {
		t.Fatalf("all unknown: groups = %+v held = %+v cohort = %+v", groups, held, cohort)
	}
	// An empty cohort resolves nothing either, and a lone group is the cohort's own result.
	if _, _, cohort = groupResolutions(t, catalogue, now, RoleLatestInput{Role: "laptop", Intent: laptopIntent, Devices: []LatestDevice{}}); cohort.State != LatestPending || cohort.Effective != nil {
		t.Fatalf("no devices: %+v", cohort)
	}
	groups, _, cohort = groupResolutions(t, catalogue, now, RoleLatestInput{Role: "laptop", Intent: laptopIntent, Devices: []LatestDevice{{ID: "d-new", Hardware: "NEW"}, {ID: "d-mid", Hardware: "MID"}}})
	if len(groups) != 1 || !reflect.DeepEqual(cohort, groups[0].Resolution) || cohort.State != LatestResolved {
		t.Fatalf("one group: cohort = %+v groups = %+v", cohort, groups)
	}
}

func TestResolveLatestGroupsPinsABuildOnlyWhenEveryMemberSharesIt(t *testing.T) {
	catalogue := catalogueOf(
		hardwareRelease("27.0.1", "26A434", "2026-09-20", "MID"),
		hardwareRelease("27.0.1", "26A5434", "2026-09-28", "NEW"),
	)
	now := utcDay("2026-09-30")
	one, _, _ := groupResolutions(t, catalogue, now, RoleLatestInput{Role: "laptop", Intent: laptopIntent, Devices: []LatestDevice{{ID: "d-mid", Hardware: "MID"}}})
	both, _, _ := groupResolutions(t, catalogue, now, RoleLatestInput{Role: "laptop", Intent: laptopIntent, Devices: []LatestDevice{{ID: "d-mid", Hardware: "MID"}, {ID: "d-new", Hardware: "NEW"}}})
	mid, group := one[0].Resolution.Effective, both[0].Resolution.Effective
	if mid.TargetBuildVersion == nil || *mid.TargetBuildVersion != "26A434" || mid.PostingDate != "2026-09-20" {
		t.Fatalf("a lone model's group = %+v", mid)
	}
	// The release reaches the pair when it reaches the later model, and its build is not pinned.
	if group.TargetBuildVersion != nil || !reflect.DeepEqual(group.Builds, []string{"26A434", "26A5434"}) || group.PostingDate != "2026-09-28" {
		t.Fatalf("a pair's group = %+v", group)
	}
}

func TestResolveLatestGroupsKeepsEachGroupsOwnDeadlineHoldAndAcknowledgement(t *testing.T) {
	catalogue := mixedCatalogue()
	devices := []LatestDevice{{ID: "d-old", Hardware: "OLD1"}, {ID: "d-new", Hardware: "NEW"}}
	now := utcDay("2026-09-30")
	first, _, _ := groupResolutions(t, catalogue, now, RoleLatestInput{Role: "server", Intent: serverIntent, Devices: devices})
	priorNew, priorOld := *groupByKey(t, first, "27.0.1").Resolution.Effective, *groupByKey(t, first, "26.7.1").Resolution.Effective

	// Re-resolved weeks later each group keeps its own deadline: the prior of one
	// group is never read as the other's.
	later := utcDay("2026-10-20")
	groups, _, _ := groupResolutions(t, catalogue, later, RoleLatestInput{Role: "server", Intent: serverIntent, IntentSetAt: now, Devices: devices, Priors: []ResolvedUpdate{priorOld, priorNew}})
	requireEffective(t, groupByKey(t, groups, "27.0.1").Resolution, LatestResolved, "27.0.1", priorNew.Deadline)
	requireEffective(t, groupByKey(t, groups, "26.7.1").Resolution, LatestResolved, "26.7.1", priorOld.Deadline)

	// A longer delay would extend both: both are held, each on its own pair of deadlines.
	longer := LatestIntent{DelayDays: 20, DeadlineTime: "03:00:00", MajorUpgrades: MajorUpgradesInclude}
	input := RoleLatestInput{Role: "server", Intent: longer, IntentSetAt: now, Devices: devices, Priors: []ResolvedUpdate{priorOld, priorNew}}
	groups, _, cohort := groupResolutions(t, catalogue, now, input)
	newest, oldest := groupByKey(t, groups, "27.0.1").Resolution, groupByKey(t, groups, "26.7.1").Resolution
	if newest.State != LatestHeld || oldest.State != LatestHeld || newest.Hold.BeforeDeadline != priorNew.Deadline || oldest.Hold.BeforeDeadline != priorOld.Deadline || !sameUpdate(newest.Effective, &priorNew) || !sameUpdate(oldest.Effective, &priorOld) || cohort.State != LatestGrouped {
		t.Fatalf("holds: %+v %+v cohort %+v", newest, oldest, cohort)
	}
	// An acknowledgement releases exactly the group it names.
	input.Acknowledgements = []LatestAcknowledgement{{LatestHold: *newest.Hold, Reason: "approved for the newest line"}}
	groups, _, _ = groupResolutions(t, catalogue, now, input)
	if got := groupByKey(t, groups, "27.0.1").Resolution; got.State != LatestResolved || got.Acknowledged == nil || got.Effective.Deadline != newest.Hold.AfterDeadline {
		t.Fatalf("acknowledged group = %+v", got)
	}
	if got := groupByKey(t, groups, "26.7.1").Resolution; got.State != LatestHeld || !sameUpdate(got.Effective, &priorOld) {
		t.Fatalf("an acknowledgement for another group released this one: %+v", got)
	}
}

// A prior is only ever applied to a group whose hardware can run it.
func TestResolveLatestGroupsNeverKeepsAPriorAboveAGroupsCeiling(t *testing.T) {
	catalogue := mixedCatalogue()
	now := utcDay("2026-09-30")
	above := ResolvedUpdate{ProductVersion: "27.0.1", Builds: []string{"26A434"}, PostingDate: "2026-09-28", AnchorDate: "2026-09-28", DelayDays: 1, Deadline: "2026-10-01T17:00:00"}
	devices := []LatestDevice{{ID: "d-old", Hardware: "OLD1"}, {ID: "d-new", Hardware: "NEW"}}
	groups, _, _ := groupResolutions(t, catalogue, now, RoleLatestInput{Role: "laptop", Intent: laptopIntent, Devices: devices, Priors: []ResolvedUpdate{above}, Prior: &above})
	if got := groupByKey(t, groups, "26.7.1").Resolution; got.Effective != nil && got.Effective.ProductVersion != "26.7.1" {
		t.Fatalf("the old line was given a prior it cannot run: %+v", got)
	}
	requireEffective(t, groupByKey(t, groups, "27.0.1").Resolution, LatestResolved, "27.0.1", above.Deadline)
}

func TestResolveLatestGroupsRefusesAnUnidentifiedOrRepeatedDevice(t *testing.T) {
	catalogue := mixedCatalogue()
	now := utcDay("2026-09-30")
	for name, devices := range map[string][]LatestDevice{
		"no id":    {{Hardware: "MID"}},
		"repeated": {{ID: "d-1", Hardware: "MID"}, {ID: "d-1", Hardware: "OLD1"}},
	} {
		if _, _, _, err := ResolveLatestGroups(catalogue, now, RoleLatestInput{Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo, Devices: devices}); !errors.Is(err, ErrLatestDeviceInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// One cohort's bad device list is reported on that cohort only.
	resolved, err := ResolveLatestRoles(catalogue, now, []RoleLatestInput{
		{Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo, Devices: []LatestDevice{{ID: "d-1", Hardware: "MID"}, {ID: "d-1", Hardware: "NEW"}}},
		{Role: "server", Intent: serverIntent, IntentSetAt: longAgo, Devices: []LatestDevice{{ID: "d-2", Hardware: "NEW"}}},
	})
	if err != nil || len(resolved) != 2 || resolved[0].Error == "" || resolved[0].Resolution.State != LatestUnresolved || len(resolved[0].Groups) != 0 || resolved[0].Groups == nil || resolved[1].Error != "" || resolved[1].Resolution.State != LatestResolved {
		t.Fatalf("resolved = %+v, %v", resolved, err)
	}
}

// Over the recorded catalogue's real hardware, in both major-version modes: each
// device is in exactly one group or held, and each group's target is one all of
// its hardware can install.
func TestResolveLatestGroupsPartitionTheRecordedCatalogueFleet(t *testing.T) {
	catalogue := recordedCatalogue(t)
	now := utcDay("2026-09-30")
	// Each device runs the highest release its hardware is listed for, so the
	// fleet spans several major versions.
	highest := map[string]string{}
	for _, release := range catalogue.Releases {
		for _, source := range release.Sources {
			for _, hardware := range source.SupportedDevices {
				if cmp, err := updateenforcement.CompareVersions(release.ProductVersion, highest[hardware]); highest[hardware] == "" || (err == nil && cmp > 0) {
					highest[hardware] = release.ProductVersion
				}
			}
		}
	}
	var devices []LatestDevice
	for hardware, version := range highest {
		devices = append(devices, LatestDevice{ID: "d-" + hardware, Hardware: hardware, OSVersion: version})
	}
	devices = append(devices, LatestDevice{ID: "d-none"}, LatestDevice{ID: "d-ghost", Hardware: "NOT-A-MAC", OSVersion: "26.6.2"})
	for name, intent := range map[string]LatestIntent{"include": laptopIntent, "exclude": {DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesExclude}} {
		t.Run(name, func(t *testing.T) {
			groups, held, cohort := groupResolutions(t, catalogue, now, RoleLatestInput{Role: "laptop", Intent: intent, Devices: devices})
			requirePartition(t, catalogue, now, devices, groups, held)
			if len(groups) < 2 || cohort.State != LatestGrouped || cohort.Effective != nil {
				t.Fatalf("a fleet that cannot all run one release resolved to %d groups, cohort %+v", len(groups), cohort)
			}
		})
	}
}

func TestPreviewNamesEachHardwareGroupAndItsTarget(t *testing.T) {
	in := previewInput(t,
		DeviceInput{ID: "laptop-new", Name: "New", Role: "laptop", Facts: updateFacts("26.6.2", "25G83", "J274AP")},
		DeviceInput{ID: "laptop-old", Name: "Old", Role: "laptop", Facts: updateFacts("26.6.2", "25G83", "J152FAP")},
		DeviceInput{ID: "laptop-silent", Name: "Silent", Role: "laptop"},
		DeviceInput{ID: "server-1", Name: "S1", Role: "server", Facts: updateFacts("26.6.2", "25G83", "J274AP")},
	)
	in.Now = utcDay("2026-09-30")
	// The intents were set today, so every group's deadline is ahead and fixed.
	in.Latest = []RoleLatestInput{{Role: "laptop", Intent: laptopIntent, IntentSetAt: in.Now}, {Role: "server", Intent: serverIntent, IntentSetAt: in.Now}}
	preview := BuildPreview(in)
	laptop, server := preview.Latest[0], preview.Latest[1]
	if laptop.Role != "laptop" || len(laptop.Groups) != 2 || laptop.Resolution.State != LatestGrouped || laptop.Resolution.Effective != nil {
		t.Fatalf("laptop = %+v", laptop)
	}
	newest, oldest := laptop.Groups[0], laptop.Groups[1]
	requireEffective(t, newest.Resolution, LatestResolved, "27.0.1", "2026-10-01T17:00:00")
	requireEffective(t, oldest.Resolution, LatestResolved, "26.7.1", "2026-10-01T17:00:00")
	if newest.Key != "27.0.1" || !reflect.DeepEqual(newest.DeviceIDs, []string{"laptop-new"}) || !reflect.DeepEqual(newest.Hardware, []string{"J274AP"}) ||
		oldest.Key != "26.7.1" || !reflect.DeepEqual(oldest.DeviceIDs, []string{"laptop-old"}) || !reflect.DeepEqual(oldest.Hardware, []string{"J152FAP"}) {
		t.Fatalf("groups = %+v", laptop.Groups)
	}
	// A device with no facts is held for its unknown hardware, not given the newest release.
	if len(laptop.HeldDevices) != 1 || laptop.HeldDevices[0].DeviceID != "laptop-silent" || laptop.HeldDevices[0].Reason != HeldHardwareUnknown {
		t.Fatalf("held = %+v", laptop.HeldDevices)
	}
	// The server cohort has the one hardware line, so its group is its own result.
	if len(server.Groups) != 1 || server.Resolution.State != LatestResolved || server.Resolution.Effective.ProductVersion != "27.0.1" || len(server.HeldDevices) != 0 {
		t.Fatalf("server = %+v", server)
	}
	encoded, err := json.Marshal(preview.Latest)
	if err != nil || strings.Contains(string(encoded), "null,\"heldDevices\"") || strings.Contains(string(encoded), "\"groups\":null") || strings.Contains(string(encoded), "\"heldDevices\":null") {
		t.Fatalf("a list is null: %s %v", encoded, err)
	}
	stale := in
	stale.CatalogueCurrent = no()
	encoded, err = json.Marshal(BuildPreview(stale).Latest)
	if err != nil || strings.Contains(string(encoded), "\"groups\":null") || strings.Contains(string(encoded), "\"heldDevices\":null") {
		t.Fatalf("a list is null on a stale catalogue: %s %v", encoded, err)
	}
}

// resolveDaily re-resolves the same cohort once a day for the given days, as the
// daily job does, with the same stored prior each time, and returns each day's
// group for the key.
func resolveDaily(t *testing.T, catalogue Catalogue, start time.Time, days int, input RoleLatestInput, key string) []LatestGroup {
	t.Helper()
	var result []LatestGroup
	for day := 0; day < days; day++ {
		groups, _, _ := groupResolutions(t, catalogue, start.AddDate(0, 0, day), input)
		result = append(result, groupByKey(t, groups, key))
	}
	return result
}

// The role stores one prior, so only one group can be matched to it. Every other
// group must not be given a deadline that slides forward each day: a daily
// re-run can never move any group's deadline later.
func TestResolveLatestGroupsDailyRerunNeverMovesAGroupDeadlineLater(t *testing.T) {
	catalogue := mixedCatalogue()
	devices := []LatestDevice{{ID: "d-old", Hardware: "OLD1", OSVersion: "26.6"}, {ID: "d-new", Hardware: "NEW", OSVersion: "27.0"}}
	prior := ResolvedUpdate{ProductVersion: "27.0.1", Builds: []string{"26A434"}, PostingDate: "2026-09-28", AnchorDate: "2026-09-30", DelayDays: 1, ReleaseAgeDays: 2, Deadline: "2026-10-01T17:00:00"}
	input := RoleLatestInput{Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo, Devices: devices, Prior: &prior, Priors: []ResolvedUpdate{prior}}
	start := utcDay("2026-09-30")
	for _, key := range []string{"27.0.1", "26.7.1"} {
		previous := ""
		for day, group := range resolveDaily(t, catalogue, start, 8, input, key) {
			if group.Resolution.Effective == nil {
				continue
			}
			deadline := group.Resolution.Effective.Deadline
			if previous != "" && deadline > previous {
				t.Fatalf("group %s: the deadline moved later on day %d: %s after %s (%+v)", key, day, deadline, previous, group.Resolution)
			}
			previous = deadline
		}
	}
	// The group with the stored prior keeps it throughout, and the other has no enforcement at all.
	for day, group := range resolveDaily(t, catalogue, start, 8, input, "27.0.1") {
		requireEffective(t, group.Resolution, LatestResolved, "27.0.1", prior.Deadline)
		_ = day
	}
	for day, group := range resolveDaily(t, catalogue, start, 8, input, "26.7.1") {
		if group.Resolution.Effective != nil || group.Resolution.Candidate != nil || group.Resolution.State != LatestUnresolved || group.HoldReason != GroupHeldPriorUnpersisted || group.Resolution.Reason == "" {
			t.Fatalf("day %d: a group with no prior of its own was given an enforcement: %+v", day, group)
		}
	}
}

// A single group that is the whole cohort behaves exactly as the whole-cohort
// resolution does, including keeping a prior whose release has left the catalogue.
func TestResolveLatestGroupsLoneGroupMatchesTheWholeCohortResolution(t *testing.T) {
	catalogue := catalogueOf(hardwareRelease("26.7.1", "25G241", "2026-09-01", "OLD1"))
	now := utcDay("2026-09-30")
	priorAt := func(version string) *ResolvedUpdate {
		return &ResolvedUpdate{ProductVersion: version, Builds: []string{"25G241"}, PostingDate: "2026-09-01", AnchorDate: "2026-09-29", DelayDays: 1, Deadline: "2026-10-01T17:00:00"}
	}
	exclude := LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesExclude}
	for name, test := range map[string]struct {
		intent LatestIntent
		prior  *ResolvedUpdate
	}{
		"release left the catalogue": {laptopIntent, priorAt("27.0.1")},
		"same version":               {laptopIntent, priorAt("26.7.1")},
		"lower prior":                {laptopIntent, priorAt("26.7.0")},
		"no prior":                   {laptopIntent, nil},
		"excluded, release left":     {exclude, priorAt("26.9")},
	} {
		t.Run(name, func(t *testing.T) {
			// Set today: the new-target deadline is ahead and fixed, so the lone group is pinned.
			whole, err := ResolveLatest(LatestResolveInput{Intent: test.intent, Catalogue: catalogue, Now: now, IntentSetAt: now, CurrentMajor: "26", Prior: test.prior})
			if err != nil {
				t.Fatal(err)
			}
			input := RoleLatestInput{Role: "laptop", Intent: test.intent, IntentSetAt: now, Devices: []LatestDevice{{ID: "d-old", Hardware: "OLD1", OSVersion: "26.6"}}, Prior: test.prior}
			if test.prior != nil {
				input.Priors = []ResolvedUpdate{*test.prior}
			}
			groups, held, cohort := groupResolutions(t, catalogue, now, input)
			if len(groups) != 1 || len(held) != 0 || !reflect.DeepEqual(cohort, whole) || !reflect.DeepEqual(groups[0].Resolution, whole) {
				t.Fatalf("lone group differs from the whole cohort:\n group %+v\n whole %+v", groups, whole)
			}
		})
	}
}

// A group resolves only while its deadline is pinned: for a stored prior of its
// version, or while anchor plus delay is still ahead (a fixed value). The role's one
// stored prior makes no difference to a group with neither, and once its delay has
// passed that group is held rather than recounted from today. Intended change from
// round 1: the same holds with no stored prior at all.
func TestResolveLatestGroupsGroupWithoutAPriorResolvesWhileItsDeadlineIsAhead(t *testing.T) {
	catalogue := mixedCatalogue()
	devices := []LatestDevice{{ID: "d-old", Hardware: "OLD1"}, {ID: "d-new", Hardware: "NEW"}}
	slow := LatestIntent{DelayDays: 30, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesInclude}
	start := utcDay("2026-09-30")
	first, _, _ := groupResolutions(t, catalogue, start, RoleLatestInput{Role: "laptop", Intent: slow, IntentSetAt: longAgo, Devices: devices})
	prior := *groupByKey(t, first, "27.0.1").Resolution.Effective
	for name, input := range map[string]RoleLatestInput{
		"no stored prior":       {Role: "laptop", Intent: slow, IntentSetAt: longAgo, Devices: devices},
		"another group's prior": {Role: "laptop", Intent: slow, IntentSetAt: longAgo, Devices: devices, Prior: &prior, Priors: []ResolvedUpdate{prior}},
	} {
		t.Run(name, func(t *testing.T) {
			// 26.7.1 was posted 2026-09-01, so its deadline is 2026-10-01T17:00:00: ahead on 09-30 only
			// (utcDay is 15:30 UTC, so by 10-01 it is within the device clock offset).
			days := simulateDays(t, catalogue, start, input)
			requireEffective(t, days[0]["26.7.1"].Resolution, LatestResolved, "26.7.1", "2026-10-01T17:00:00")
			for day := 1; day < len(days); day++ {
				if group := days[day]["26.7.1"]; group.Resolution.Effective != nil || group.HoldReason != GroupHeldPriorUnpersisted {
					t.Fatalf("day %d: a past deadline was recounted from today: %+v", day, group)
				}
			}
			// 27.0.1 was posted 2026-09-28: its deadline 2026-10-28T17:00:00 is ahead throughout.
			for _, group := range days {
				requireEffective(t, group["27.0.1"].Resolution, LatestResolved, "27.0.1", prior.Deadline)
			}
		})
	}
}

// A device already past its group's target stays in the group: it is neither
// held nor moved, and the group names it so the reader sees it.
func TestResolveLatestGroupsDeviceAheadOfItsGroupTarget(t *testing.T) {
	catalogue := mixedCatalogue()
	now := utcDay("2026-09-30")
	devices := []LatestDevice{{ID: "d-ahead", Hardware: "NEW", OSVersion: "27.1"}, {ID: "d-level", Hardware: "NEW", OSVersion: "27.0.1"}, {ID: "d-behind", Hardware: "MID", OSVersion: "26.6"}, {ID: "d-unread", Hardware: "NEW", OSVersion: "unknown"}}
	groups, held, _ := groupResolutions(t, catalogue, now, RoleLatestInput{Role: "laptop", Intent: laptopIntent, Devices: devices})
	requirePartition(t, catalogue, now, devices, groups, held)
	group := groupByKey(t, groups, "27.0.1")
	if len(held) != 0 || !reflect.DeepEqual(group.DeviceIDs, []string{"d-ahead", "d-behind", "d-level", "d-unread"}) || !reflect.DeepEqual(group.AheadDeviceIDs, []string{"d-ahead"}) {
		t.Fatalf("group = %+v held = %+v", group, held)
	}
	requireEffective(t, group.Resolution, LatestResolved, "27.0.1", "2026-10-01T17:00:00")
	// Excluding major upgrades keeps the device in its own line and flags it the same way.
	exclude := LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesExclude}
	groups, _, _ = groupResolutions(t, catalogue, now, RoleLatestInput{Role: "laptop", Intent: exclude, Devices: []LatestDevice{{ID: "d-26", Hardware: "MID", OSVersion: "26.9"}, {ID: "d-26b", Hardware: "MID", OSVersion: "26.6"}}})
	if got := groupByKey(t, groups, "26.7.1"); !reflect.DeepEqual(got.AheadDeviceIDs, []string{"d-26"}) {
		t.Fatalf("group = %+v", got)
	}
	// The preview carries the list, and a group without one carries an empty list.
	in := previewInput(t, DeviceInput{ID: "laptop-ahead", Name: "A", Role: "laptop", Facts: updateFacts("27.2", "26C1", "J274AP")}, DeviceInput{ID: "laptop-old", Name: "B", Role: "laptop", Facts: updateFacts("26.6.2", "25G83", "J152FAP")})
	in.Now = now
	in.Latest = []RoleLatestInput{{Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo}}
	preview := BuildPreview(in).Latest[0]
	newest, oldest := preview.Groups[0], preview.Groups[1]
	if !reflect.DeepEqual(newest.AheadDeviceIDs, []string{"laptop-ahead"}) || oldest.AheadDeviceIDs == nil || len(oldest.AheadDeviceIDs) != 0 {
		t.Fatalf("preview groups = %+v", preview.Groups)
	}
}

// Whenever a cohort has a device list and cannot be resolved, it names no target:
// the role's stored prior is hardware-blind and is not shown as the cohort's.
func TestUnresolvedCohortWithDevicesNamesNoTarget(t *testing.T) {
	prior := ResolvedUpdate{ProductVersion: "27.0.1", Builds: []string{"26A434"}, PostingDate: "2026-09-28", AnchorDate: "2026-09-30", DelayDays: 1, Deadline: "2026-10-01T17:00:00"}
	now := utcDay("2026-09-30")
	bad := []LatestDevice{{ID: "d-1", Hardware: "OLD1"}, {ID: "d-1", Hardware: "NEW"}}
	resolved, err := ResolveLatestRoles(mixedCatalogue(), now, []RoleLatestInput{
		{Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo, Prior: &prior, Devices: bad},
		{Role: "server", Intent: LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesExclude}, IntentSetAt: longAgo, Prior: &prior, Devices: nil, CurrentMajor: "not a version"},
	})
	if err != nil || resolved[0].Error == "" || resolved[0].Resolution.Effective != nil {
		t.Fatalf("with devices: %+v, %v", resolved[0], err)
	}
	// Without a device list the role-level prior is still the only thing there is to show.
	if resolved[1].Error == "" || resolved[1].Resolution.State != LatestUnresolved || !sameUpdate(resolved[1].Resolution.Effective, &prior) {
		t.Fatalf("without devices: %+v", resolved[1])
	}
	in := previewInput(t, DeviceInput{ID: "laptop-new", Name: "N", Role: "laptop", Facts: updateFacts("26.6.2", "25G83", "J274AP")}, DeviceInput{ID: "laptop-old", Name: "O", Role: "laptop", Facts: updateFacts("26.6.2", "25G83", "J152FAP")})
	in.Now = now
	in.Latest = []RoleLatestInput{{Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo, Prior: &prior}}
	in.CatalogueCurrent = no()
	if got := BuildPreview(in).Latest[0]; got.Resolution.State != LatestUnresolved || got.Resolution.Effective != nil || got.Groups == nil || got.HeldDevices == nil {
		t.Fatalf("stale catalogue: %+v", got)
	}
}

// The lone group keeps a prior above its target only when that release has left
// the catalogue. If the release is still listed (for hardware that has since left
// the cohort), this group's hardware cannot install it and it is not kept; the
// group then resolves to its own target only while that deadline is pinned (the
// delay still ahead) and is held once it is not. Intended change from round 1: the
// round-1 form of this test resolved it from a long-set intent to today plus the
// delay, which slides daily.
func TestResolveLatestGroupsLoneGroupNeverKeepsAPriorItsHardwareCannotInstall(t *testing.T) {
	now := utcDay("2026-09-30")
	above := ResolvedUpdate{ProductVersion: "27.0.1", Builds: []string{"26A434"}, PostingDate: "2026-09-28", AnchorDate: "2026-09-29", DelayDays: 1, Deadline: "2026-10-01T17:00:00"}
	devices := []LatestDevice{{ID: "d-old", Hardware: "OLD1", OSVersion: "26.6"}}
	input := RoleLatestInput{Role: "laptop", Intent: laptopIntent, IntentSetAt: now, Devices: devices, Prior: &above, Priors: []ResolvedUpdate{above}}
	groups, held, cohort := groupResolutions(t, mixedCatalogue(), now, input)
	requirePartition(t, mixedCatalogue(), now, devices, groups, held)
	requireEffective(t, cohort, LatestResolved, "26.7.1", "2026-10-01T17:00:00")
	// With the delay already passed there is no pinned deadline: held, not retained at 27.0.1.
	input.IntentSetAt = longAgo
	groups, _, cohort = groupResolutions(t, mixedCatalogue(), now, input)
	if cohort.Effective != nil || groups[0].HoldReason != GroupHeldPriorUnpersisted {
		t.Fatalf("cohort = %+v group = %+v", cohort, groups[0])
	}
	// A lower stored prior is a retarget, not a pin: with the delay passed the group is held as well.
	lower := above
	lower.ProductVersion, lower.Builds = "26.7.0", []string{"25G200"}
	input.Prior, input.Priors = &lower, []ResolvedUpdate{lower}
	for day, groups := range simulateDays(t, mixedCatalogue(), now, input) {
		if group := groups["26.7.1"]; group.HoldReason != GroupHeldPriorUnpersisted || group.Resolution.Effective != nil {
			t.Fatalf("day %d: a retarget with no pinned deadline was resolved: %+v", day, group)
		}
	}
	input.Prior, input.Priors = &above, []ResolvedUpdate{above}
	// With 27.0.1 gone from the catalogue altogether, the prior is retained with its stored deadline,
	// whatever the delay (retained carries the stored deadline).
	gone := catalogueOf(hardwareRelease("26.7.1", "25G241", "2026-09-01", "OLD1", "OLD2", "MID"))
	_, _, cohort = groupResolutions(t, gone, now, input)
	requireEffective(t, cohort, LatestRetained, "27.0.1", above.Deadline)
}

// simulateDays re-resolves one cohort on each of five consecutive days, as the daily
// job does, with the same stored priors and intent each time, and checks the
// invariants of the hardware-aware path: no group's deadline ever moves later, and
// a group with no pinned deadline is held with no enforcement rather than resolved.
// It returns, per day, the groups by key.
func simulateDays(t *testing.T, catalogue Catalogue, start time.Time, input RoleLatestInput) []map[string]LatestGroup {
	t.Helper()
	deadlines := map[string]string{}
	var days []map[string]LatestGroup
	for day := 0; day < 5; day++ {
		groups, _, _ := groupResolutions(t, catalogue, start.AddDate(0, 0, day), input)
		byKey := map[string]LatestGroup{}
		for _, group := range groups {
			byKey[group.Key] = group
			effective := group.Resolution.Effective
			if group.HoldReason != "" && (effective != nil || group.Resolution.State != LatestUnresolved) {
				t.Fatalf("day %d: a held group has an enforcement: %+v", day, group)
			}
			if effective == nil {
				continue
			}
			if previous, ok := deadlines[group.Key]; ok && effective.Deadline > previous {
				t.Fatalf("day %d: group %s deadline moved later: %s after %s", day, group.Key, effective.Deadline, previous)
			}
			deadlines[group.Key] = effective.Deadline
		}
		days = append(days, byKey)
	}
	return days
}

// A lone group whose stored prior cannot be kept (its release is still listed, but
// for hardware that left the cohort) has no pinned deadline once its delay has
// passed: it is held every day, never resolved to a deadline of today plus the delay.
func TestResolveLatestGroupsLoneGroupWithoutAPinnedDeadlineIsHeldEveryDay(t *testing.T) {
	catalogue := mixedCatalogue()
	devices := []LatestDevice{{ID: "d-old", Hardware: "OLD1", OSVersion: "26.6"}}
	dropped := ResolvedUpdate{ProductVersion: "27.0.1", Builds: []string{"26A434"}, PostingDate: "2026-09-28", AnchorDate: "2026-09-29", DelayDays: 1, Deadline: "2026-10-01T17:00:00"}
	start := utcDay("2026-09-30")
	// Intent set long ago: the delay has passed on the first day and nothing pins the deadline.
	input := RoleLatestInput{Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo, Devices: devices, Prior: &dropped, Priors: []ResolvedUpdate{dropped}}
	for day, groups := range simulateDays(t, catalogue, start, input) {
		if group := groups["26.7.1"]; group.HoldReason != GroupHeldPriorUnpersisted || group.Resolution.Effective != nil {
			t.Fatalf("day %d: %+v", day, group)
		}
	}
	// Intent set on the first day: that day's deadline is ahead and fixed, so the group resolves; then it is held.
	input.IntentSetAt = start
	days := simulateDays(t, catalogue, start, input)
	requireEffective(t, days[0]["26.7.1"].Resolution, LatestResolved, "26.7.1", "2026-10-01T17:00:00")
	for day := 1; day < len(days); day++ {
		if group := days[day]["26.7.1"]; group.HoldReason != GroupHeldPriorUnpersisted || group.Resolution.Effective != nil {
			t.Fatalf("day %d: %+v", day, group)
		}
	}
}

// Several groups and no stored prior at all: a group resolves only while its
// deadline is ahead and fixed, and is held once its delay has passed.
func TestResolveLatestGroupsWithNoStoredPriorAreHeldOnceTheirDelayHasPassed(t *testing.T) {
	catalogue := mixedCatalogue()
	devices := []LatestDevice{{ID: "d-old", Hardware: "OLD1", OSVersion: "26.6"}, {ID: "d-new", Hardware: "NEW", OSVersion: "27.0"}}
	start := utcDay("2026-09-30")
	input := RoleLatestInput{Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo, Devices: devices}
	for day, groups := range simulateDays(t, catalogue, start, input) {
		if len(groups) != 2 {
			t.Fatalf("day %d: %+v", day, groups)
		}
		for key, group := range groups {
			if group.HoldReason != GroupHeldPriorUnpersisted || group.Resolution.Effective != nil {
				t.Fatalf("day %d group %s: %+v", day, key, group)
			}
		}
	}
	input.IntentSetAt = start
	days := simulateDays(t, catalogue, start, input)
	for key, want := range map[string]string{"27.0.1": "2026-10-01T17:00:00", "26.7.1": "2026-10-01T17:00:00"} {
		requireEffective(t, days[0][key].Resolution, LatestResolved, key, want)
		for day := 1; day < len(days); day++ {
			if group := days[day][key]; group.HoldReason != GroupHeldPriorUnpersisted || group.Resolution.Effective != nil {
				t.Fatalf("day %d group %s: %+v", day, key, group)
			}
		}
	}
}
