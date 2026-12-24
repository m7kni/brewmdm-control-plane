package softwareupdate

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// latestDeviceList is a fixed LatestDeviceSource for re-resolution tests.
type latestDeviceList struct {
	byRole  map[string][]LatestDevice
	partial bool
}

func (l *latestDeviceList) LatestDevices(context.Context, pgx.Tx) (map[string][]LatestDevice, bool, error) {
	result := map[string][]LatestDevice{}
	for role, devices := range l.byRole {
		result[role] = append([]LatestDevice(nil), devices...)
	}
	return result, !l.partial, nil
}

// j700Devices gives each cohort one Mac whose hardware every release built by
// ordinaryRelease lists.
var j700Devices = &latestDeviceList{byRole: map[string][]LatestDevice{
	"laptop": {{ID: "laptop-1", Hardware: "J700AP", OSVersion: "26.6"}},
	"server": {{ID: "server-1", Hardware: "J700AP", OSVersion: "26.6"}},
}}

// The stored path end to end: ReResolveLatest reads each cohort's devices,
// resolves by hardware (never hardware-blind) and stores each group's
// resolution, so a long-set intent's groups stay resolved with fixed deadlines
// across daily runs, a joining device is held rather than moving a stored
// deadline later, and a change of key keeps every stored record.
func TestLatestGroupResolutionsPersistAcrossDailyReResolution(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	h := updateHarness(ctx, t)
	pool := h.ApplicationPool()
	inTx := func(fn func(pgx.Tx) error) error {
		tx, err := pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err := fn(tx); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	if err := inTx(func(tx pgx.Tx) error { return SetLatestIntent(ctx, tx, "laptop", laptopIntent, uuid.Nil, longAgo) }); err != nil {
		t.Fatal(err)
	}
	groups := func() map[string]LatestGroupRecord {
		t.Helper()
		stored, err := LoadLatestGroups(ctx, pool, "laptop")
		if err != nil {
			t.Fatal(err)
		}
		byKey := map[string]LatestGroupRecord{}
		for _, record := range stored {
			byKey[record.Key] = record
		}
		return byKey
	}
	revision := func() int64 {
		t.Helper()
		stored, err := LoadLatest(ctx, pool, false, "laptop")
		if err != nil || len(stored) != 1 {
			t.Fatalf("%+v (%v)", stored, err)
		}
		return stored[0].ResolutionRevision
	}
	run := func(source LatestDeviceSource, catalogue Catalogue, now time.Time, acks map[string]LatestAcknowledgement) RoleLatestResolution {
		t.Helper()
		got, err := ReResolveLatest(ctx, pool, source, catalogue, now, acks)
		if err != nil || len(got) != 1 || got[0].Role != "laptop" {
			t.Fatalf("ReResolveLatest = %+v (%v)", got, err)
		}
		return got[0]
	}

	// AC2: the cohort is resolved with its devices. Hardware-blind, the cohort's
	// one target would be 27.0.1, which OLD1 cannot install.
	catalogue := mixedCatalogue()
	devices := &latestDeviceList{byRole: map[string][]LatestDevice{"laptop": {{ID: "d-old", Hardware: "OLD1", OSVersion: "26.6"}, {ID: "d-new", Hardware: "NEW", OSVersion: "27.0"}}}}
	start := utcDay("2026-09-30")
	for day := 0; day < 5; day++ {
		got := run(devices, catalogue, start.AddDate(0, 0, day), nil)
		if got.Error != "" || got.Resolution.State != LatestGrouped || got.Resolution.Effective != nil || len(got.Groups) != 2 {
			t.Fatalf("day %d: %+v", day, got)
		}
		for _, key := range []string{"27.0.1", "26.7.1"} {
			requireEffective(t, groupByKey(t, got.Groups, key).Resolution, LatestResolved, key, "2026-10-01T17:00:00")
			if groupByKey(t, got.Groups, key).Provisional {
				t.Fatalf("day %d: a stored group is reported provisional", day)
			}
		}
		stored := groups()
		if len(stored) != 2 || stored["26.7.1"].Accepted.Deadline != "2026-10-01T17:00:00" || stored["27.0.1"].Accepted.Deadline != "2026-10-01T17:00:00" ||
			!reflect.DeepEqual(stored["26.7.1"].Hardware, []string{"OLD1"}) || !reflect.DeepEqual(stored["26.7.1"].DeviceIDs, []string{"d-old"}) || stored["26.7.1"].VacatedAt != nil {
			t.Fatalf("day %d: stored %+v", day, stored)
		}
		// The first run stores both groups (one revision); later runs change nothing.
		if got := revision(); got != 1 {
			t.Fatalf("day %d: resolution revision %d", day, got)
		}
	}
	// A grouped cohort stores no cohort-level target.
	if stored, _ := LoadLatest(ctx, pool, false, "laptop"); stored[0].Prior != nil {
		t.Fatalf("a grouped cohort stored a cohort target: %+v", stored[0].Prior)
	}

	// A device whose hardware was offered 27.0.1 later joins its group: the group
	// is held on its stored deadline and the hold is stored.
	late := catalogueOf(append(append([]Release(nil), catalogue.Releases...), hardwareRelease("27.0.1", "26A434", "2026-10-05", "LATE"))...)
	devices.byRole["laptop"] = append(devices.byRole["laptop"], LatestDevice{ID: "d-late", Hardware: "LATE", OSVersion: "27.0"})
	got := run(devices, late, utcDay("2026-10-05"), nil)
	joined := groupByKey(t, got.Groups, "27.0.1")
	hold := LatestHold{Version: "27.0.1", BeforeDeadline: "2026-10-01T17:00:00", AfterDeadline: "2026-10-06T17:00:00"}
	if joined.Resolution.State != LatestHeld || joined.Resolution.Effective.Deadline != "2026-10-01T17:00:00" || joined.Resolution.Hold == nil || *joined.Resolution.Hold != hold {
		t.Fatalf("joined group = %+v", joined)
	}
	if stored := groups()["27.0.1"]; stored.Accepted.Deadline != "2026-10-01T17:00:00" || stored.Hold == nil || *stored.Hold != hold || !reflect.DeepEqual(stored.Hardware, []string{"LATE", "NEW"}) {
		t.Fatalf("stored after the join = %+v", stored)
	}
	// Only the exact acknowledgement releases it, and it is stored with its reason.
	run(devices, late, utcDay("2026-10-05"), map[string]LatestAcknowledgement{"laptop": {LatestHold: LatestHold{Version: "27.0.1", BeforeDeadline: hold.BeforeDeadline, AfterDeadline: "2026-10-07T17:00:00"}, Reason: "not this one"}})
	if stored := groups()["27.0.1"]; stored.Accepted.Deadline != "2026-10-01T17:00:00" || stored.Acknowledged != nil {
		t.Fatalf("a different acknowledgement released the hold: %+v", stored)
	}
	got = run(devices, late, utcDay("2026-10-05"), map[string]LatestAcknowledgement{"laptop": {LatestHold: hold, Reason: "owner approved"}})
	requireEffective(t, groupByKey(t, got.Groups, "27.0.1").Resolution, LatestResolved, "27.0.1", "2026-10-06T17:00:00")
	var reason string
	if err := pool.QueryRow(ctx, `SELECT acknowledgement_reason FROM mdm_update_latest_group_resolutions WHERE role='laptop' AND group_key='27.0.1'`).Scan(&reason); err != nil || reason != "owner approved" {
		t.Fatalf("acknowledgement reason = %q (%v)", reason, err)
	}
	if stored := groups()["27.0.1"]; stored.Accepted.Deadline != "2026-10-06T17:00:00" || stored.Hold != nil || stored.Acknowledged == nil || *stored.Acknowledged != hold {
		t.Fatalf("acknowledged record = %+v", stored)
	}

	// Key change downward: 26.7.1 leaves the catalogue for OLD1 in favour of
	// nothing, so OLD1 is offered only an older 26.7.0. It is held on 26.7.1 and
	// the record keeps it; nothing is deleted.
	older := catalogueOf(hardwareRelease("26.7.0", "25G200", "2026-08-01", "OLD1"), hardwareRelease("27.0.1", "26A434", "2026-09-28", "NEW"), hardwareRelease("27.0.1", "26A434", "2026-10-05", "LATE"))
	for day := 0; day < 2; day++ {
		got = run(devices, older, utcDay("2026-10-06").AddDate(0, 0, day), nil)
		var lowered *LatestHeldDevice
		for i := range got.HeldDevices {
			if got.HeldDevices[i].DeviceID == "d-old" {
				lowered = &got.HeldDevices[i]
			}
		}
		if lowered == nil || lowered.Reason != HeldTargetLowered {
			t.Fatalf("day %d: OLD1 was not held: %+v", day, got)
		}
		for _, group := range got.Groups {
			if group.Key == "26.7" {
				t.Fatalf("day %d: OLD1 moved down: %+v", day, got.Groups)
			}
		}
		stored := groups()
		if record := stored["26.7.1"]; record.VacatedAt == nil || !reflect.DeepEqual(record.Hardware, []string{"OLD1"}) || !reflect.DeepEqual(record.DeviceIDs, []string{"d-old"}) || record.Accepted.Deadline != "2026-10-01T17:00:00" {
			t.Fatalf("day %d: 26.7.1 record = %+v", day, record)
		}
		if _, made := stored["26.7"]; made || len(stored) != 2 {
			t.Fatalf("day %d: records = %+v", day, stored)
		}
	}

	// A partial device list resolves and stores nothing.
	before := revision()
	if got := run(&latestDeviceList{byRole: devices.byRole, partial: true}, catalogue, utcDay("2026-10-08"), nil); got.Error == "" || got.Resolution.Effective != nil {
		t.Fatalf("partial device list = %+v", got)
	}
	if revision() != before {
		t.Fatal("a partial device list stored a resolution")
	}
	// No device source at all is refused before anything is read.
	if _, err := ReResolveLatest(ctx, pool, nil, catalogue, utcDay("2026-10-08"), nil); !errors.Is(err, ErrLatestDevicesRequired) {
		t.Fatalf("nil device source = %v", err)
	}

	// The application role cannot delete a record, and the table refuses rows the
	// reader would refuse.
	if _, err := pool.Exec(ctx, `DELETE FROM mdm_update_latest_group_resolutions WHERE role='laptop'`); err == nil {
		t.Fatal("the application role deleted a stored group resolution")
	}
	for name, statement := range map[string]string{
		"bad key":              `UPDATE mdm_update_latest_group_resolutions SET group_key='27.x' WHERE role='laptop' AND group_key='27.0.1'`,
		"bad deadline":         `UPDATE mdm_update_latest_group_resolutions SET resolved_local_deadline='soon' WHERE role='laptop' AND group_key='27.0.1'`,
		"hold not later":       `UPDATE mdm_update_latest_group_resolutions SET hold_after_deadline=resolved_local_deadline WHERE role='laptop' AND group_key='27.0.1'`,
		"half acknowledgement": `UPDATE mdm_update_latest_group_resolutions SET acknowledgement_reason=NULL WHERE role='laptop' AND group_key='27.0.1'`,
		"blank reason":         `UPDATE mdm_update_latest_group_resolutions SET acknowledgement_reason=' ' WHERE role='laptop' AND group_key='27.0.1'`,
		"current, no hardware": `UPDATE mdm_update_latest_group_resolutions SET hardware='{}' WHERE role='laptop' AND group_key='27.0.1'`,
		"current, no devices":  `UPDATE mdm_update_latest_group_resolutions SET device_ids='{}' WHERE role='laptop' AND group_key='27.0.1'`,
		"negative age":         `UPDATE mdm_update_latest_group_resolutions SET resolved_release_age_days=-1 WHERE role='laptop' AND group_key='27.0.1'`,
		"unknown cohort":       `INSERT INTO mdm_update_latest_group_resolutions(role,group_key,hardware,resolved_os_version,resolved_builds,resolved_posting_date,resolved_anchor_date,resolved_delay_days,resolved_release_age_days,resolved_local_deadline,resolved_at,device_ids) VALUES('server','27.0.1','{NEW}','27.0.1','{26A434}','2026-09-28','2026-09-30',1,2,'2026-10-01T17:00:00',now(),'{d-new}')`,
	} {
		if _, err := h.AdminPool().Exec(ctx, statement); err == nil {
			t.Fatalf("%s accepted by the table", name)
		}
	}
	// Clearing the intent is the one way a cohort's records go.
	if err := inTx(func(tx pgx.Tx) error { return ClearLatestIntent(ctx, tx, "laptop") }); err != nil {
		t.Fatal(err)
	}
	if left := groups(); len(left) != 0 {
		t.Fatalf("records left after clearing the intent: %+v", left)
	}
}
