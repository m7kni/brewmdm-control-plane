package schema_test

import (
	"bytes"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestProfileCohortMovementsUpgrade(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	prior, index := auditSchemaAt(t, current, "320")
	next := auditSchemaAfter(t, current, index)
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, next)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	// Keep an old writer and its prepared statement across the trigger change.
	app := h.ApplicationPool()
	const write = `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
 SELECT gen_random_uuid(),gen_random_uuid()::text,'DeviceInformation','example',now()+interval '1 hour' FROM generate_series(1,3)`
	const movements = `SELECT jsonb_agg(to_jsonb(m) ORDER BY id)::text FROM mdm_cohort_source_movements m WHERE source_name='mdm_commands'`
	mustExec(ctx, t, app, write)
	before := chainText(ctx, t, app, movements)
	fingerprinttest.Apply(ctx, t, h, next)
	assertMigrationState(ctx, t, h, next, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("upgraded catalogue differs from fresh install")
	}
	if chainText(ctx, t, app, movements) != before {
		t.Fatal("migration changed existing movements")
	}
	mustExec(ctx, t, app, write)
	var matched int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM mdm_commands c JOIN mdm_cohort_source_movements m
 ON m.source_name='mdm_commands' AND m.operation='INSERT'
 AND m.new_key=mdm_cohort_key_hash(to_jsonb(c),ARRAY['id']) AND m.new_row=mdm_cohort_row_hash(to_jsonb(c))`).Scan(&matched); err != nil || matched != 6 {
		t.Fatalf("old writer matched %d command movements: %v", matched, err)
	}
}
