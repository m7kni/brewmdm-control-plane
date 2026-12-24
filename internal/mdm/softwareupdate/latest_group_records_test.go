package softwareupdate

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

// storedDay is one day of a storing caller's re-resolution: the cohort result
// and the group records it stores, which feed the next day.
type storedDay struct {
	cohort  RoleLatestResolution
	groups  map[string]LatestGroup
	held    map[string]LatestHeldDevice
	records map[string]LatestGroupRecord
}

// rerunStored re-resolves one cohort on each of the given days, as a storing
// caller does: each day's input carries the group records the previous day
// stored. catalogues and devices may change per day (index by day, the last
// entry repeats). It checks that a group with a stored record never has its
// enforced deadline moved later without a hold, and that no record is dropped.
func rerunStored(t *testing.T, input RoleLatestInput, start time.Time, days int, catalogues []Catalogue, devices [][]LatestDevice) []storedDay {
	t.Helper()
	if input.StoredGroups == nil {
		input.StoredGroups = []LatestGroupRecord{}
	}
	pick := func(day int, n int) int { return min(day, n-1) }
	var result []storedDay
	for day := 0; day < days; day++ {
		input.Devices = devices[pick(day, len(devices))]
		before := map[string]LatestGroupRecord{}
		for _, record := range input.StoredGroups {
			before[record.Key] = record
		}
		resolved, err := ResolveLatestRoles(catalogues[pick(day, len(catalogues))], start.AddDate(0, 0, day), []RoleLatestInput{input})
		if err != nil || resolved[0].Error != "" {
			t.Fatalf("day %d: %+v (%v)", day, resolved, err)
		}
		item := resolved[0]
		entry := storedDay{cohort: item, groups: map[string]LatestGroup{}, held: map[string]LatestHeldDevice{}, records: map[string]LatestGroupRecord{}}
		for _, group := range item.Groups {
			entry.groups[group.Key] = group
			if old, ok := before[group.Key]; ok && group.Resolution.Effective != nil && group.Resolution.Effective.Deadline > old.Accepted.Deadline && group.Resolution.State != LatestResolved {
				t.Fatalf("day %d: group %s enforces %s after its stored %s", day, group.Key, group.Resolution.Effective.Deadline, old.Accepted.Deadline)
			}
			if old, ok := before[group.Key]; ok && group.Resolution.State == LatestResolved && group.Resolution.Effective.Deadline > old.Accepted.Deadline && group.Resolution.Acknowledged == nil {
				t.Fatalf("day %d: group %s deadline moved later without an acknowledged hold: %s after %s", day, group.Key, group.Resolution.Effective.Deadline, old.Accepted.Deadline)
			}
		}
		for _, device := range item.HeldDevices {
			entry.held[device.DeviceID] = device
		}
		for _, record := range item.Records {
			entry.records[record.Key] = record
		}
		for key := range before {
			if _, kept := entry.records[key]; !kept {
				t.Fatalf("day %d: the stored %s record was dropped", day, key)
			}
		}
		input.StoredGroups = item.Records
		input.Acknowledgement = nil
		result = append(result, entry)
	}
	return result
}

// The red case for BMC-0422 (persist per-hardware-group enforce-latest
// resolutions). An intent set long ago leaves every group's anchor plus delay
// in the past. Without stored group resolutions each group is held every day
// (D166, group-prior-unpersisted); with them, each group resolves on the first
// day, its resolution is stored, and on every later day it stays resolved with
// that same deadline.
func TestStoredGroupsKeepALongSetIntentResolvedWithFixedDeadlines(t *testing.T) {
	catalogue := mixedCatalogue()
	devices := []LatestDevice{{ID: "d-old", Hardware: "OLD1", OSVersion: "26.6"}, {ID: "d-new", Hardware: "NEW", OSVersion: "27.0"}}
	start := utcDay("2026-09-30")
	input := RoleLatestInput{Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo}
	days := rerunStored(t, input, start, 5, []Catalogue{catalogue}, [][]LatestDevice{devices})
	for day, entry := range days {
		if len(entry.groups) != 2 || len(entry.held) != 0 || entry.cohort.Resolution.State != LatestGrouped {
			t.Fatalf("day %d: %+v", day, entry.cohort)
		}
		for _, key := range []string{"27.0.1", "26.7.1"} {
			group := entry.groups[key]
			if group.HoldReason != "" {
				t.Fatalf("day %d: group %s held: %+v", day, key, group)
			}
			requireEffective(t, group.Resolution, LatestResolved, key, "2026-10-01T17:00:00")
			// Minor 1 (D216): before its first store the deadline is counted from
			// today and is marked provisional; once stored it never is.
			if group.Provisional != (day == 0) {
				t.Fatalf("day %d: group %s provisional = %v", day, key, group.Provisional)
			}
			record := entry.records[key]
			if record.Accepted.Deadline != "2026-10-01T17:00:00" || record.VacatedAt != nil || record.Hold != nil || !record.ResolvedAt.Equal(start) {
				t.Fatalf("day %d: stored %s = %+v", day, key, record)
			}
		}
	}
	// An unchanged group is stored once: later days produce the same records, so
	// nothing is rewritten.
	for day := 1; day < len(days); day++ {
		if !reflect.DeepEqual(days[day].records, days[0].records) {
			t.Fatalf("day %d rewrote the records: %+v after %+v", day, days[day].records, days[0].records)
		}
	}
	if !reflect.DeepEqual(days[0].records["26.7.1"].Hardware, []string{"OLD1"}) || !reflect.DeepEqual(days[0].records["27.0.1"].Hardware, []string{"NEW"}) {
		t.Fatalf("stored hardware = %+v", days[0].records)
	}
	// The same days with nothing stored are held, as before: the store is what pins them.
	for day, groups := range simulateDays(t, catalogue, start, RoleLatestInput{Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo, Devices: devices}) {
		for key, group := range groups {
			if group.HoldReason != GroupHeldPriorUnpersisted {
				t.Fatalf("day %d: group %s without a store = %+v", day, key, group)
			}
		}
	}
}

// R35's membership move: a device joins a group whose deadline was pinned by its
// anchor, and its hardware was offered the release later, so the group's release
// date (the latest member's) moves later. With the group's resolution stored,
// that never moves the stored deadline: the group is held on it, the hold is
// stored, and only an exact acknowledgement extends it.
func TestStoredGroupDeadlineNeverMovesLaterWhenADeviceJoins(t *testing.T) {
	early := hardwareRelease("27.0.1", "26A434", "2026-09-28", "NEW")
	late := hardwareRelease("27.0.1", "26A434", "2026-10-03", "LATE")
	catalogue := catalogueOf(hardwareRelease("26.7.1", "25G241", "2026-09-01", "OLD1"), early, late)
	before := []LatestDevice{{ID: "d-old", Hardware: "OLD1", OSVersion: "26.6"}, {ID: "d-new", Hardware: "NEW", OSVersion: "27.0"}}
	after := append(append([]LatestDevice(nil), before...), LatestDevice{ID: "d-late", Hardware: "LATE", OSVersion: "27.0"})
	start := utcDay("2026-09-30")
	// Ten days from the 27.0.1 posting: 2026-10-08T03:00:00, still ahead on day 0, so pinned by its anchor.
	input := RoleLatestInput{Role: "server", Intent: serverIntent, IntentSetAt: longAgo}
	days := rerunStored(t, input, start, 6, []Catalogue{catalogue}, [][]LatestDevice{before, before, before, before, after})
	requireEffective(t, days[0].groups["27.0.1"].Resolution, LatestResolved, "27.0.1", "2026-10-08T03:00:00")
	joined := days[4].groups["27.0.1"]
	if joined.Resolution.State != LatestHeld || joined.Resolution.Effective.Deadline != "2026-10-08T03:00:00" ||
		joined.Resolution.Hold == nil || *joined.Resolution.Hold != (LatestHold{Version: "27.0.1", BeforeDeadline: "2026-10-08T03:00:00", AfterDeadline: "2026-10-13T03:00:00"}) {
		t.Fatalf("after the join = %+v", joined)
	}
	if !reflect.DeepEqual(joined.DeviceIDs, []string{"d-late", "d-new"}) {
		t.Fatalf("members = %v", joined.DeviceIDs)
	}
	record := days[4].records["27.0.1"]
	if record.Accepted.Deadline != "2026-10-08T03:00:00" || record.Hold == nil || record.Hold.AfterDeadline != "2026-10-13T03:00:00" || !reflect.DeepEqual(record.Hardware, []string{"LATE", "NEW"}) {
		t.Fatalf("stored after the join = %+v", record)
	}
	// The next day it is still held on the stored deadline.
	if group := days[5].groups["27.0.1"]; group.Resolution.State != LatestHeld || group.Resolution.Effective.Deadline != "2026-10-08T03:00:00" {
		t.Fatalf("day 5 = %+v", group)
	}
	// An exact acknowledgement releases it; the acknowledged extension is stored with its reason.
	input.StoredGroups, input.Devices = days[5].cohort.Records, after
	input.Acknowledgement = &LatestAcknowledgement{LatestHold: *record.Hold, Reason: "owner approved"}
	resolved, err := ResolveLatestRoles(catalogue, start.AddDate(0, 0, 6), []RoleLatestInput{input})
	if err != nil || resolved[0].Error != "" {
		t.Fatalf("%+v (%v)", resolved, err)
	}
	requireEffective(t, groupByKey(t, resolved[0].Groups, "27.0.1").Resolution, LatestResolved, "27.0.1", "2026-10-13T03:00:00")
	for _, stored := range resolved[0].Records {
		if stored.Key != "27.0.1" {
			continue
		}
		if stored.Accepted.Deadline != "2026-10-13T03:00:00" || stored.Hold != nil || stored.Acknowledged == nil || *stored.Acknowledged != *record.Hold || stored.AcknowledgementReason != "owner approved" {
			t.Fatalf("acknowledged record = %+v", stored)
		}
	}
}

// A group's key is its target version, so a key change is a change of target.
// Upward (a newer release reaches the hardware) is a retarget: the new key is a
// new group, resolved and stored, and the old record is kept, vacated, with its
// accepted deadline unchanged. Downward (the catalogue stops offering the
// hardware its stored target) is refused: its devices are held on the target
// they have, the higher record keeps their hardware, and they are not moved down
// until a release at or above their stored target is offered again. No record
// is ever dropped.
func TestStoredGroupKeyChangeNeverDropsAnEnforcedDeadline(t *testing.T) {
	devices := []LatestDevice{{ID: "d-old", Hardware: "OLD1", OSVersion: "26.6"}, {ID: "d-new", Hardware: "NEW", OSVersion: "27.0"}}
	base := []Release{hardwareRelease("26.7.1", "25G241", "2026-09-01", "OLD1"), hardwareRelease("27.0.1", "26A434", "2026-09-28", "NEW")}
	newer := append(append([]Release(nil), base...), hardwareRelease("26.7.2", "25G300", "2026-10-01", "OLD1"))
	newest := append(append([]Release(nil), base...), hardwareRelease("26.7.3", "25G400", "2026-10-05", "OLD1"))
	start := utcDay("2026-09-30")
	input := RoleLatestInput{Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo}
	catalogues := []Catalogue{catalogueOf(base...), catalogueOf(newer...), catalogueOf(base...), catalogueOf(base...), catalogueOf(base...), catalogueOf(newest...)}
	days := rerunStored(t, input, start, 6, catalogues, [][]LatestDevice{devices})

	requireEffective(t, days[0].groups["26.7.1"].Resolution, LatestResolved, "26.7.1", "2026-10-01T17:00:00")
	// Day 1, upward: 26.7.2 is a new group with its own deadline; 26.7.1 is kept and vacated.
	requireEffective(t, days[1].groups["26.7.2"].Resolution, LatestResolved, "26.7.2", "2026-10-02T17:00:00")
	if _, still := days[1].groups["26.7.1"]; still {
		t.Fatalf("day 1 groups = %+v", days[1].groups)
	}
	old := days[1].records["26.7.1"]
	if old.Accepted.Deadline != "2026-10-01T17:00:00" || old.VacatedAt == nil || !old.VacatedAt.Equal(start.AddDate(0, 0, 1)) || len(old.Hardware) != 0 {
		t.Fatalf("day 1 vacated record = %+v", old)
	}
	// Days 2 to 4, downward: 26.7.2 has left the catalogue. The device is held on its 26.7.2 target,
	// never placed in a 26.7.1 group, and the 26.7.2 record keeps its hardware and deadline.
	for day := 2; day <= 4; day++ {
		held, ok := days[day].held["d-old"]
		if !ok || held.Reason != HeldTargetLowered || held.Hardware != "OLD1" {
			t.Fatalf("day %d: d-old = %+v (groups %+v)", day, held, days[day].groups)
		}
		if _, lowered := days[day].groups["26.7.1"]; lowered {
			t.Fatalf("day %d: the device was moved down: %+v", day, days[day].groups)
		}
		kept := days[day].records["26.7.2"]
		if !reflect.DeepEqual(kept.Hardware, []string{"OLD1"}) || kept.Accepted.Deadline != "2026-10-02T17:00:00" || kept.VacatedAt == nil {
			t.Fatalf("day %d: 26.7.2 record = %+v", day, kept)
		}
		if vacated := days[day].records["26.7.1"]; vacated.Accepted.Deadline != "2026-10-01T17:00:00" || vacated.VacatedAt == nil {
			t.Fatalf("day %d: 26.7.1 record = %+v", day, vacated)
		}
	}
	// Day 5: a release above the stored target places the device again, as a retarget.
	requireEffective(t, days[5].groups["26.7.3"].Resolution, LatestResolved, "26.7.3", "2026-10-06T17:00:00")
	if _, held := days[5].held["d-old"]; held || len(days[5].records["26.7.2"].Hardware) != 0 {
		t.Fatalf("day 5: held %+v, 26.7.2 record %+v", days[5].held, days[5].records["26.7.2"])
	}
	if len(days[5].records) != 4 {
		t.Fatalf("day 5 records = %+v", days[5].records)
	}
	// The NEW group was untouched throughout.
	for day, entry := range days {
		requireEffective(t, entry.groups["27.0.1"].Resolution, LatestResolved, "27.0.1", "2026-10-01T17:00:00")
		if day > 0 && !entry.records["27.0.1"].ResolvedAt.Equal(start) {
			t.Fatalf("day %d: the 27.0.1 record was rewritten: %+v", day, entry.records["27.0.1"])
		}
	}
}

// A group whose devices all leave is kept, vacated, with its accepted deadline;
// when a device returns to it, its stored record pins the deadline again instead
// of a new one being counted from that day.
func TestStoredGroupThatDisappearsIsKeptAndPinsItsDeadlineOnReturn(t *testing.T) {
	both := []LatestDevice{{ID: "d-old", Hardware: "OLD1", OSVersion: "26.6"}, {ID: "d-new", Hardware: "NEW", OSVersion: "27.0"}}
	onlyNew := both[1:]
	start := utcDay("2026-09-30")
	input := RoleLatestInput{Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo}
	days := rerunStored(t, input, start, 5, []Catalogue{mixedCatalogue()}, [][]LatestDevice{both, onlyNew, onlyNew, both})
	gone := days[1].records["26.7.1"]
	if gone.VacatedAt == nil || gone.Accepted.Deadline != "2026-10-01T17:00:00" || len(gone.Hardware) != 0 {
		t.Fatalf("vacated record = %+v", gone)
	}
	if days[2].records["26.7.1"].VacatedAt == nil || !days[2].records["26.7.1"].VacatedAt.Equal(*gone.VacatedAt) {
		t.Fatalf("vacated time moved: %+v", days[2].records["26.7.1"])
	}
	for day := 3; day <= 4; day++ {
		requireEffective(t, days[day].groups["26.7.1"].Resolution, LatestResolved, "26.7.1", "2026-10-01T17:00:00")
		if record := days[day].records["26.7.1"]; record.VacatedAt != nil || !reflect.DeepEqual(record.Hardware, []string{"OLD1"}) {
			t.Fatalf("day %d: returned record = %+v", day, record)
		}
	}
}

// With major upgrades excluded, one hardware model on two major versions is two
// groups. A record of the other major version never holds a device as lowered.
func TestStoredGroupsOfAnotherMajorVersionNeverHoldADevice(t *testing.T) {
	devices := []LatestDevice{{ID: "d-26", Hardware: "MID", OSVersion: "26.6"}, {ID: "d-27", Hardware: "MID", OSVersion: "27.0"}}
	exclude := LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesExclude}
	input := RoleLatestInput{Role: "laptop", Intent: exclude, IntentSetAt: longAgo}
	for day, entry := range rerunStored(t, input, utcDay("2026-09-30"), 3, []Catalogue{mixedCatalogue()}, [][]LatestDevice{devices}) {
		if len(entry.held) != 0 || len(entry.groups) != 2 {
			t.Fatalf("day %d: held %+v groups %+v", day, entry.held, entry.groups)
		}
		requireEffective(t, entry.groups["26.7.1"].Resolution, LatestResolved, "26.7.1", "2026-10-01T17:00:00")
		requireEffective(t, entry.groups["27.0.1"].Resolution, LatestResolved, "27.0.1", "2026-10-01T17:00:00")
	}
}

// A stored record that does not describe its own key, or a hold that is not for
// its accepted deadline, refuses the cohort instead of being taken as a prior.
func TestUnreadableStoredGroupRecordsRefuseTheCohort(t *testing.T) {
	devices := []LatestDevice{{ID: "d-old", Hardware: "OLD1", OSVersion: "26.6"}}
	good := LatestGroupRecord{Key: "26.7.1", Hardware: []string{"OLD1"}, Accepted: ResolvedUpdate{ProductVersion: "26.7.1", Builds: []string{"25G241"}, PostingDate: "2026-09-01", AnchorDate: "2026-09-30", DelayDays: 1, Deadline: "2026-10-01T17:00:00"}}
	wrongKey := good
	wrongKey.Key = "26.7"
	badHold := good
	badHold.Hold = &LatestHold{Version: "26.7.1", BeforeDeadline: "2026-09-01T17:00:00", AfterDeadline: "2026-10-05T17:00:00"}
	badPayload := good
	badPayload.Accepted.Deadline = "soon"
	for name, records := range map[string][]LatestGroupRecord{"key": {wrongKey}, "hold": {badHold}, "payload": {badPayload}, "duplicate": {good, good}} {
		resolved, err := ResolveLatestRoles(mixedCatalogue(), utcDay("2026-09-30"), []RoleLatestInput{{Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo, Devices: devices, StoredGroups: records}})
		if err != nil || resolved[0].Error != ErrLatestPriorUnreadable.Error() || resolved[0].Records != nil || resolved[0].Resolution.Effective != nil {
			t.Fatalf("%s: %+v (%v)", name, resolved, err)
		}
	}
}

// AC2: re-resolution of stored cohorts is never hardware-blind. Without a device
// source nothing is read or resolved.
func TestReResolveLatestRefusesToRunWithoutDevices(t *testing.T) {
	if _, err := ReResolveLatest(t.Context(), nil, nil, mixedCatalogue(), utcDay("2026-09-30"), nil); !errors.Is(err, ErrLatestDevicesRequired) {
		t.Fatalf("ReResolveLatest without devices = %v", err)
	}
	if _, _, err := resolveAndStoreLatest(t.Context(), nil, StoredLatest{Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo}, mixedCatalogue(), utcDay("2026-09-30"), nil, nil); !errors.Is(err, ErrLatestDevicesRequired) {
		t.Fatalf("resolveAndStoreLatest without devices = %v", err)
	}
}

// R50 M1 (D216): a joining Mac whose hardware is served by a different build of
// the group's version must never be handed the stored build pin it cannot
// install. The stored version and deadline are kept and the pin is dropped
// (a version-level target); the joining device is not held separately. The same
// holds when a vacated record is revived by hardware on another build.
func TestStoredGroupDropsABuildPinAJoiningMacCannotInstall(t *testing.T) {
	catalogue := catalogueOf(hardwareRelease("26.7.1", "25G241", "2026-09-01", "OLD1"),
		hardwareRelease("27.0.1", "26A434", "2026-09-28", "NEW"), hardwareRelease("27.0.1", "26A5434", "2026-10-03", "LATE"))
	old := LatestDevice{ID: "d-old", Hardware: "OLD1", OSVersion: "26.6"}
	newer := LatestDevice{ID: "d-new", Hardware: "NEW", OSVersion: "27.0"}
	late := LatestDevice{ID: "d-late", Hardware: "LATE", OSVersion: "27.0"}
	start := utcDay("2026-09-30")
	requireVersionLevel := func(t *testing.T, label string, group LatestGroup) {
		t.Helper()
		effective := group.Resolution.Effective
		if effective == nil || effective.ProductVersion != "27.0.1" || effective.Deadline != "2026-10-08T03:00:00" || effective.TargetBuildVersion != nil {
			t.Fatalf("%s: effective = %+v (state %s)", label, effective, group.Resolution.State)
		}
		if _, err := effective.Payload(); err != nil {
			t.Fatalf("%s: payload: %v", label, err)
		}
	}
	input := RoleLatestInput{Role: "server", Intent: serverIntent, IntentSetAt: longAgo}
	days := rerunStored(t, input, start, 6, []Catalogue{catalogue}, [][]LatestDevice{{old, newer}, {old, newer}, {old, newer}, {old, newer}, {old, newer, late}})
	if pin := days[0].groups["27.0.1"].Resolution.Effective.TargetBuildVersion; pin == nil || *pin != "26A434" {
		t.Fatalf("day 0 pin = %v", pin)
	}
	for day := 4; day <= 5; day++ {
		group := days[day].groups["27.0.1"]
		requireVersionLevel(t, "joined", group)
		if _, held := days[day].held["d-late"]; held || !reflect.DeepEqual(group.DeviceIDs, []string{"d-late", "d-new"}) {
			t.Fatalf("day %d: the joining Mac was held or left out: %+v", day, group)
		}
		if record := days[day].records["27.0.1"]; record.Accepted.TargetBuildVersion != nil || record.Accepted.Deadline != "2026-10-08T03:00:00" {
			t.Fatalf("day %d: stored = %+v", day, record.Accepted)
		}
	}
	// Revival: NEW leaves, the record is vacated with its 26A434 pin, then LATE alone returns to it.
	revived := rerunStored(t, input, start, 4, []Catalogue{catalogue}, [][]LatestDevice{{old, newer}, {old}, {old}, {old, late}})
	if revived[1].records["27.0.1"].VacatedAt == nil {
		t.Fatalf("not vacated: %+v", revived[1].records["27.0.1"])
	}
	requireVersionLevel(t, "revived", revived[3].groups["27.0.1"])
}

// R50 M2 (D216): a device whose facts are unreadable for a day keeps its stored
// group membership, so when its stored release is then pulled it is held
// target-lowered, never given a fresh lower deadline.
func TestStoredGroupKeepsADeviceWhileItsHardwareIsUnknown(t *testing.T) {
	base := []Release{hardwareRelease("26.7.1", "25G241", "2026-09-01", "OLD1"), hardwareRelease("27.0.1", "26A434", "2026-09-28", "NEW")}
	withPatch := catalogueOf(append(append([]Release(nil), base...), hardwareRelease("26.7.2", "25G300", "2026-09-29", "OLD1"))...)
	pulled := catalogueOf(base...)
	known := []LatestDevice{{ID: "d-old", Hardware: "OLD1", OSVersion: "26.6"}, {ID: "d-new", Hardware: "NEW", OSVersion: "27.0"}}
	unknown := []LatestDevice{{ID: "d-old"}, {ID: "d-new", Hardware: "NEW", OSVersion: "27.0"}}
	input := RoleLatestInput{Role: "laptop", Intent: laptopIntent, IntentSetAt: longAgo}
	days := rerunStored(t, input, utcDay("2026-09-30"), 5, []Catalogue{withPatch, withPatch, pulled}, [][]LatestDevice{known, unknown, unknown, known})
	requireEffective(t, days[0].groups["26.7.2"].Resolution, LatestResolved, "26.7.2", "2026-10-01T17:00:00")
	if days[1].held["d-old"].Reason != HeldHardwareUnknown {
		t.Fatalf("day 1: %+v", days[1].held)
	}
	for day := 3; day <= 4; day++ {
		if held := days[day].held["d-old"]; held.Reason != HeldTargetLowered {
			t.Fatalf("day %d: facts back after the pull: d-old = %+v, groups %+v", day, held, days[day].groups)
		}
		if _, lowered := days[day].groups["26.7.1"]; lowered {
			t.Fatalf("day %d: d-old was given a lower target: %+v", day, days[day].groups["26.7.1"])
		}
		if record := days[day].records["26.7.2"]; record.Accepted.Deadline != "2026-10-01T17:00:00" {
			t.Fatalf("day %d: 26.7.2 record = %+v", day, record)
		}
	}
}
