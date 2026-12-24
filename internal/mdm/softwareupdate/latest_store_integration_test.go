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

func TestEnforceLatestIntentStoreResolvesHoldsAndRefusesBadRows(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	h := updateHarness(ctx, t)
	pool := h.ApplicationPool()
	catalogue := catalogueOf(ordinaryRelease("27.0", "26A428", "2026-09-14"), ordinaryRelease("27.0.1", "26A434", "2026-09-28"))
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
	set := func(role string, intent LatestIntent, at time.Time) {
		t.Helper()
		if err := inTx(func(tx pgx.Tx) error { return SetLatestIntent(ctx, tx, role, intent, uuid.Nil, at) }); err != nil {
			t.Fatalf("SetLatestIntent(%s) = %v", role, err)
		}
	}
	load := func() []StoredLatest {
		t.Helper()
		stored, err := LoadLatest(ctx, pool, false)
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	set("laptop", laptopIntent, utcDay("2026-09-01"))
	set("server", serverIntent, utcDay("2026-09-01"))

	got, err := ReResolveLatest(ctx, pool, j700Devices, catalogue, utcDay("2026-09-28"), nil)
	if err != nil || len(got) != 2 || got[0].Error != "" || got[1].Error != "" {
		t.Fatalf("ReResolveLatest = %+v (%v)", got, err)
	}
	requireEffective(t, got[0].Resolution, LatestResolved, "27.0.1", "2026-09-29T17:00:00")
	requireEffective(t, got[1].Resolution, LatestResolved, "27.0.1", "2026-10-08T03:00:00")
	stored := load()
	// The accepted resolution reloads intact, builds, anchor and release age included.
	if len(stored) != 2 || !sameUpdate(stored[0].Prior, got[0].Resolution.Effective) || !sameUpdate(stored[1].Prior, got[1].Resolution.Effective) || stored[0].ResolutionRevision != 1 {
		t.Fatalf("accepted resolutions did not round-trip: %+v vs %+v", stored, got)
	}

	// Saving the same intent again changes neither its revision nor its date.
	set("laptop", laptopIntent, utcDay("2026-09-29"))
	if again := load(); again[0].IntentRevision != stored[0].IntentRevision || !again[0].IntentSetAt.Equal(stored[0].IntentSetAt) {
		t.Fatalf("an unchanged intent was re-dated: %+v", again[0])
	}

	// Lengthening the laptop delay restarts it from today and is held; the stored prior is untouched.
	longer := LatestIntent{DelayDays: 10, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesInclude}
	set("laptop", longer, utcDay("2026-09-29"))
	held, err := ReResolveLatest(ctx, pool, j700Devices, catalogue, utcDay("2026-09-29"), nil)
	if err != nil || held[0].Resolution.State != LatestHeld || held[0].Resolution.Hold == nil {
		t.Fatalf("extension not held: %+v (%v)", held, err)
	}
	if after := load(); !sameUpdate(after[0].Prior, stored[0].Prior) || after[0].IntentRevision != 2 || !sameUpdate(held[0].Resolution.Effective, stored[0].Prior) {
		t.Fatalf("held resolution changed or lost the prior: %+v", after[0])
	}
	// An acknowledgement for another cohort changes nothing; the exact one is stored with its reason.
	exact := *held[0].Resolution.Hold
	if _, err := ReResolveLatest(ctx, pool, j700Devices, catalogue, utcDay("2026-09-29"), map[string]LatestAcknowledgement{"server": {LatestHold: exact, Reason: "wrong cohort"}}); err != nil {
		t.Fatal(err)
	}
	if after := load(); after[0].Prior.Deadline != "2026-09-29T17:00:00" {
		t.Fatalf("another cohort's acknowledgement released the laptop hold: %+v", after[0].Prior)
	}
	if _, err := ReResolveLatest(ctx, pool, j700Devices, catalogue, utcDay("2026-09-29"), map[string]LatestAcknowledgement{"laptop": {LatestHold: exact, Reason: "owner approved"}}); err != nil {
		t.Fatal(err)
	}
	var deadline, reason string
	read := func() error {
		return pool.QueryRow(ctx, `SELECT resolved_local_deadline,resolved_acknowledgement_reason FROM mdm_update_latest_intents WHERE role='laptop'`).Scan(&deadline, &reason)
	}
	if err := read(); err != nil || deadline != "2026-10-09T17:00:00" || reason != "owner approved" {
		t.Fatalf("acknowledged extension = %q %q (%v)", deadline, reason, err)
	}
	// A routine re-resolution afterwards keeps the reason and the deadline.
	if _, err := ReResolveLatest(ctx, pool, j700Devices, catalogue, utcDay("2026-10-02"), nil); err != nil {
		t.Fatal(err)
	}
	if err := read(); err != nil || deadline != "2026-10-09T17:00:00" || reason != "owner approved" {
		t.Fatalf("a routine re-resolution changed the acknowledged extension: %q %q (%v)", deadline, reason, err)
	}

	// One cohort that cannot be resolved does not block the other.
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_update_latest_intents SET delay_days=91 WHERE role='server'`); err != nil {
		t.Fatal(err)
	}
	next := catalogueOf(ordinaryRelease("27.0.1", "26A434", "2026-09-28"), ordinaryRelease("27.0.2", "26A500", "2026-10-03"))
	mixed, err := ReResolveLatest(ctx, pool, j700Devices, next, utcDay("2026-10-03"), nil)
	if err != nil || mixed[1].Error == "" || mixed[1].Resolution.State != LatestUnresolved || mixed[0].Error != "" {
		t.Fatalf("one cohort's failure leaked: %+v (%v)", mixed, err)
	}
	requireEffective(t, mixed[0].Resolution, LatestResolved, "27.0.2", "2026-10-13T17:00:00")
	after := load()
	if after[0].Prior.ProductVersion != "27.0.2" || after[1].Prior.ProductVersion != "27.0.1" {
		t.Fatalf("laptop not persisted past the server failure: %+v %+v", after[0].Prior, after[1].Prior)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_update_latest_intents SET delay_days=10 WHERE role='server'`); err != nil {
		t.Fatal(err)
	}

	// A save bound to a stale intent or resolution revision writes nothing.
	snapshot := load()
	resolved := LatestResolution{State: LatestResolved, Effective: &ResolvedUpdate{ProductVersion: "27.0.2", Builds: []string{"26A500"}, PostingDate: "2026-10-03", AnchorDate: "2026-10-03", Deadline: "2026-10-14T17:00:00"}}
	if _, err := ReResolveLatest(ctx, pool, j700Devices, next, utcDay("2026-10-03"), nil); err != nil {
		t.Fatal(err)
	}
	err = inTx(func(tx pgx.Tx) error { return SaveLatestResolution(ctx, tx, snapshot[0], resolved, "", time.Now()) })
	if !errors.Is(err, ErrLatestIntentChanged) {
		t.Fatalf("a save from a stale resolution revision = %v", err)
	}
	set("server", LatestIntent{DelayDays: 0, DeadlineTime: "01:00:00", MajorUpgrades: MajorUpgradesInclude}, time.Now())
	err = inTx(func(tx pgx.Tx) error { return SaveLatestResolution(ctx, tx, load()[1], resolved, "", time.Now()) })
	if err != nil {
		t.Fatal(err)
	}
	err = inTx(func(tx pgx.Tx) error { return SaveLatestResolution(ctx, tx, snapshot[1], resolved, "", time.Now()) })
	if !errors.Is(err, ErrLatestIntentChanged) {
		t.Fatalf("a save from a stale intent revision = %v", err)
	}
	if !reflect.DeepEqual(load()[1].Prior.Builds, []string{"26A500"}) {
		t.Fatalf("builds were not stored: %+v", load()[1].Prior)
	}

	// Rows the Go validator would refuse are refused by the table too.
	for name, statement := range map[string]string{
		"unknown cohort":        `INSERT INTO mdm_update_latest_intents(role,delay_days,deadline_local_time,intent_revision,set_at) VALUES('kiosk',1,'17:00:00',1,now())`,
		"negative delay":        `UPDATE mdm_update_latest_intents SET delay_days=-1 WHERE role='laptop'`,
		"bad time":              `UPDATE mdm_update_latest_intents SET deadline_local_time='24:00:00' WHERE role='laptop'`,
		"bad major mode":        `UPDATE mdm_update_latest_intents SET major_upgrades='always' WHERE role='laptop'`,
		"partial resolution":    `UPDATE mdm_update_latest_intents SET resolved_posting_date=NULL WHERE role='laptop'`,
		"resolution w/o builds": `UPDATE mdm_update_latest_intents SET resolved_builds=NULL WHERE role='laptop'`,
		"orphan build":          `UPDATE mdm_update_latest_intents SET resolved_os_version=NULL,resolved_builds=NULL,resolved_posting_date=NULL,resolved_anchor_date=NULL,resolved_delay_days=NULL,resolved_release_age_days=NULL,resolved_local_deadline=NULL,resolved_at=NULL WHERE role='laptop'`,
		"zero revision":         `UPDATE mdm_update_latest_intents SET intent_revision=0 WHERE role='laptop'`,
		"negative age":          `UPDATE mdm_update_latest_intents SET resolved_release_age_days=-1 WHERE role='laptop'`,
		"blank acknowledgment":  `UPDATE mdm_update_latest_intents SET resolved_acknowledgement_reason='  ' WHERE role='laptop'`,
	} {
		if _, err := h.AdminPool().Exec(ctx, statement); err == nil {
			t.Fatalf("%s accepted by the table", name)
		}
	}
	if err := inTx(func(tx pgx.Tx) error {
		return SetLatestIntent(ctx, tx, "laptop", LatestIntent{DelayDays: 91, DeadlineTime: "17:00:00"}, uuid.Nil, time.Now())
	}); !errors.Is(err, ErrLatestIntentInvalid) {
		t.Fatalf("out-of-bound delay stored: %v", err)
	}
	if err := inTx(func(tx pgx.Tx) error { return ClearLatestIntent(ctx, tx, "laptop") }); err != nil {
		t.Fatal(err)
	}
	if err := inTx(func(tx pgx.Tx) error { return ClearLatestIntent(ctx, tx, "laptop") }); !errors.Is(err, ErrLatestNotFound) {
		t.Fatalf("second clear = %v", err)
	}
}
