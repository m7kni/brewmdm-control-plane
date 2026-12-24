package inventory

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/store/inventorydb"
)

type driftPlan struct {
	inventorydb.DBTX
	expanded bool
	queries  int
}

func (db *driftPlan) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	db.queries++
	rows, err := db.DBTX.Query(ctx, "EXPLAIN (ANALYZE, TIMING OFF) "+sql, args...)
	if err != nil {
		return nil, err
	}
	lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	for _, line := range lines {
		if strings.Contains(line, "Function Scan on jsonb_array_elements") {
			db.expanded = true
		}
	}
	return db.DBTX.Query(ctx, sql, args...)
}

func TestRollupDriftDetectionAvoidsExpandingEveryInstallation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startRepairSchema(t)
	db := h.ApplicationPool()
	service := NewService(db, audit.NewPostgresAppender())
	seedRepairFleet(ctx, t, h, service, time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond))
	// A formula is explicit if any installed version was requested. Leave
	// a transitive version first to catch a first-element-only shortcut.
	if _, err := db.Exec(ctx, `UPDATE device_homebrew_inventory_current_packages
 SET facts=jsonb_set(facts,'{installed}', '[{"installedOnRequest":false,"version":"0"}]'::jsonb || (facts->'installed'))
 WHERE token='jq'`); err != nil {
		t.Fatal(err)
	}
	plan := &driftPlan{DBTX: db}
	drift, err := inventorydb.New(plan).ListDriftedInventoryPackageRollups(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(drift) != 0 {
		t.Fatalf("unexpected drift after adding a transitive version: %v", drift)
	}
	if plan.queries != 1 || plan.expanded {
		t.Fatalf("drift check ran %d queries, expanded installation arrays: %v", plan.queries, plan.expanded)
	}
}
