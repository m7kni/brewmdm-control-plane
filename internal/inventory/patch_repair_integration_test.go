package inventory

import (
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

func TestRollupRepairRestoresPatchEvidenceInBoundedBatches(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startRepairSchema(t)
	pool := h.ApplicationPool()
	seedRepairFleet(ctx, t, h, NewService(pool, audit.NewPostgresAppender()), time.Now().UTC().Add(-time.Hour))
	for _, sql := range []string{
		`DELETE FROM patch_package_versions WHERE token='tree'`,
		`UPDATE patch_package_versions SET devices=9 WHERE token='jq' AND outdated=1`,
		`DELETE FROM patch_outdated_devices`,
		`INSERT INTO patch_resolution_evidence(transition_sequence,device_id,kind,tap_key,token,advisory_id) VALUES(7,gen_random_uuid(),'formula','','ghost','gone')`,
	} {
		tag, err := h.MigrationPool().Exec(ctx, sql)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("seed drift %q: %v, %v", sql, tag, err)
		}
	}
	r := NewRollupRepairRunner(pool, time.Hour, 1)
	healed, contended, err := r.RepairOnce(ctx)
	if err != nil || contended || healed != 4 {
		t.Fatalf("repaired %d rows, want 4, contended=%t: %v", healed, contended, err)
	}
	var correct bool
	if err := pool.QueryRow(ctx, `SELECT NOT EXISTS (TABLE patch_package_versions EXCEPT TABLE patch_version_counts)
 AND NOT EXISTS (TABLE patch_version_counts EXCEPT TABLE patch_package_versions)
 AND NOT EXISTS (TABLE patch_outdated_devices EXCEPT TABLE patch_device_counts)
 AND NOT EXISTS (TABLE patch_device_counts EXCEPT TABLE patch_outdated_devices)
 AND NOT EXISTS (SELECT FROM patch_resolution_evidence)`).Scan(&correct); err != nil || !correct {
		t.Fatalf("repair disagrees with inventory: %v", err)
	}
	if n, busy, err := r.RepairOnce(ctx); err != nil || busy || n != 0 {
		t.Fatalf("clean pass repaired %d, busy=%t: %v", n, busy, err)
	}
}
