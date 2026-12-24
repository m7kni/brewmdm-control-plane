package softwareupdate

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// BMC-0440: a new intent with no mode is stored as include; an intent stored
// with an explicit mode keeps it, exclude included.
func TestLatestIntentStoreKeepsExplicitMajorUpgrades(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	h := updateHarness(ctx, t)
	pool := h.ApplicationPool()
	set := func(role string, intent LatestIntent) {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err := SetLatestIntent(ctx, tx, role, intent, uuid.Nil, utcDay("2026-09-01")); err != nil {
			t.Fatalf("SetLatestIntent(%s) = %v", role, err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	modes := func() map[string]string {
		t.Helper()
		stored, err := LoadLatest(ctx, pool, false)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, item := range stored {
			got[item.Role] = item.Intent.MajorUpgrades
		}
		return got
	}
	set("laptop", LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00"})
	set("server", LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesExclude})
	if got := modes(); got["laptop"] != MajorUpgradesInclude || got["server"] != MajorUpgradesExclude {
		t.Fatalf("stored modes = %v, want laptop include (unset) and server exclude (explicit)", got)
	}
	// A row stored as exclude before the default changed reads back as exclude:
	// the default applies to an unset intent only, never to a stored row.
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_update_latest_intents SET major_upgrades='exclude' WHERE role='laptop'`); err != nil {
		t.Fatal(err)
	}
	if got := modes(); got["laptop"] != MajorUpgradesExclude || got["server"] != MajorUpgradesExclude {
		t.Fatalf("a stored exclude was not kept: %v", got)
	}
	var revision int64
	if err := pool.QueryRow(ctx, `SELECT intent_revision FROM mdm_update_latest_intents WHERE role='server'`).Scan(&revision); err != nil || revision != 1 {
		t.Fatalf("server intent revision = %d (%v)", revision, err)
	}
}
