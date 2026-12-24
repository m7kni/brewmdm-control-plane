package report

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type inventoryReadCounter struct {
	pgx.Tx
	reads                        int
	versions, outdated, evidence int
}

func (tx *inventoryReadCounter) Query(ctx context.Context, statement string, args ...any) (pgx.Rows, error) {
	if strings.Contains(statement, "device_homebrew_inventory_current_packages") ||
		strings.Contains(statement, "patch_package_versions") || strings.Contains(statement, "patch_outdated_devices") {
		tx.reads++
	}
	if strings.Contains(statement, "patch_package_versions") {
		tx.versions++
	}
	if strings.Contains(statement, "patch_outdated_devices") {
		tx.outdated++
	}
	if strings.Contains(statement, "patch_resolution_evidence") {
		tx.evidence++
	}
	return tx.Tx.Query(ctx, statement, args...)
}

func TestPatchComplianceSharesPackageCountsAndAvailability(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startReportSchema(t)
	f := seedPatchComplianceState(ctx, t, h)
	// Retiring a Mac removes it from both populations but cannot move the
	// earliest retained sighting of a version that active Macs still offer.
	early := f.generatedAt.Add(-42 * day)
	obs := seedPatchObservation(ctx, t, h.ApplicationPool(), f.revoked, early)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages
 (device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
 VALUES ($1,'formula','homebrew/core','curl',$2,$3,'{"outdated":true,"currentVersion":"8.5"}')`, f.revoked, obs, early); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, h.ApplicationPool(), func(tx pgx.Tx) error {
		counted := &inventoryReadCounter{Tx: tx}
		source, err := patchCompliance(ctx, counted, patchInput(f).Window, f.generatedAt)
		if err != nil {
			return err
		}
		var rows []Row
		if err := source(func(r Row) error { rows = append(rows, r); return nil }); err != nil {
			return err
		}
		wantFields(t, onlyRow(t, rows, "package", "package", "homebrew/core/curl"), "devices", int64(2), "outdatedDevices", int64(1), "newerVersions", []string{"8.5"}, "newerVersionFirstObservedAt", early.Format(time.RFC3339Nano), "daysSinceNewerVersion", int64(42))
		wantFields(t, onlyRow(t, rows, "fleet", "", nil), "outdatedDevices", int64(1))
		// One query for totals and version dates, one for the affected device IDs.
		if counted.reads != 2 {
			t.Errorf("patch compliance read inventory in %d queries, want 2", counted.reads)
		}
		if counted.versions != 1 || counted.outdated != 1 || counted.evidence != 2 {
			t.Errorf("projection reads for versions, outdated membership and finding evidence = %d, %d, %d, want 1, 1, 2", counted.versions, counted.outdated, counted.evidence)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
