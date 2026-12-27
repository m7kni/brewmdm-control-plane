package schema_test

import (
	"bytes"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestStorageRetentionUpgrade(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	prior, index := auditSchemaAt(t, current, "328")
	next := auditSchemaAfter(t, current, index)
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, next)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	for _, q := range []string{
		`INSERT INTO quota_maintenance_receipts VALUES(gen_random_uuid(),'resolved-identity-pruning',7,now()-interval '400 days')`,
		`INSERT INTO retention_maintenance_receipts VALUES(gen_random_uuid(),'raw-inventory-evidence',1,sha256('old'),now()-interval '500 days',5,now()-interval '400 days')`,
		`INSERT INTO maintenance_domain_runs(run_id,domain,scheduled_at) VALUES(gen_random_uuid(),'retention',now()-interval '300 days')`,
		`INSERT INTO retention_maintenance_receipts VALUES(gen_random_uuid(),'raw-inventory-evidence',1,sha256('unfinished'),now()-interval '300 days',9,now()-interval '299 days')`,
		`INSERT INTO catalogue_availability_baseline_snapshots SELECT gen_random_uuid(),'fixture',d,d,sha256('fixture'),'stale',true,d FROM (VALUES(now()-interval '400 days'),(now())) v(d)`,
	} {
		if _, err := h.ApplicationPool().Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	fingerprinttest.Apply(ctx, t, h, next)
	assertMigrationState(ctx, t, h, next, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	const counts = `SELECT (SELECT count(*) FROM quota_maintenance_receipts WHERE affected_count=7),
 (SELECT count(*) FROM retention_maintenance_receipts WHERE affected_count=5),
 (SELECT count(*) FROM catalogue_availability_baseline_snapshots WHERE generator_format='fixture')`
	check := func(quota, retention, lists int) {
		t.Helper()
		var a, b, c int
		if err := h.ApplicationPool().QueryRow(ctx, counts).Scan(&a, &b, &c); err != nil || a != quota || b != retention || c != lists {
			t.Fatalf("quota, retention, lists = %d,%d,%d (%v), want %d,%d,%d", a, b, c, err, quota, retention, lists)
		}
	}
	check(1, 1, 2)
	for _, q := range []string{`SELECT public.prune_maintenance_receipts()`, `SELECT public.prune_availability_baselines(now()-interval '30 days',10)`} {
		if _, err := h.ApplicationPool().Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	check(0, 0, 1)
	// A retention child has its own ID. It must survive until its parent
	// completes, even after a long interruption.
	var kept bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT FROM retention_maintenance_receipts WHERE policy_authority_fingerprint=sha256('unfinished'))`).Scan(&kept); err != nil || !kept {
		t.Fatalf("receipt for unfinished work = %v, %v", kept, err)
	}
}
