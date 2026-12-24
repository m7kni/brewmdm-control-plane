package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// TestDeviceTagsMigrationKeepsDetailsAndAdmitsOnlyTheTagsField walks the step
// that adds free-form device tags (#2943). Existing details survive with an
// empty tag set, and the closed audit projection admits "tags" only after it.
func TestDeviceTagsMigrationKeepsDetailsAndAdmitsOnlyTheTagsField(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return bytes.Contains(step.SQL, []byte("ADD COLUMN tags text[]"))
	})
	if index < 1 {
		t.Fatal("missing device tags migration after an immutable predecessor")
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	prior := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)

	app := h.ApplicationPool()
	actor, device := uuid.New(), uuid.New()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := app.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix) VALUES($1,'Tags fixture','test','active',$2,1,clock_timestamp(),'macos','/opt/homebrew')`, device, actor)
	exec(`INSERT INTO device_details(device_id,department,updated_by_user_id,updated_at) VALUES($1,'Fixture department',$2,clock_timestamp())`, device, actor)
	const auditSQL = `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('device.details.changed',$1,$2,clock_timestamp(),$3::jsonb)`
	const tagged = `{"schemaVersion":1,"source":"console","fields":["tags"]}`
	var pgErr *pgconn.PgError
	if _, err := app.Exec(ctx, auditSQL, actor, device, tagged); !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("predecessor tags audit = %v, want CHECK violation", err)
	}

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if upgraded := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(upgraded, fresh) {
		t.Fatal("upgraded catalog differs from a fresh install")
	}
	var department string
	var tags []string
	if err := app.QueryRow(ctx, `SELECT department,tags FROM device_details WHERE device_id=$1`, device).Scan(&department, &tags); err != nil || department != "Fixture department" || len(tags) != 0 {
		t.Fatalf("upgraded department=%q tags=%v: %v; want the department kept and an empty set", department, tags, err)
	}
	exec(auditSQL, actor, device, tagged)
	exec(`UPDATE device_details SET tags=ARRAY['loan pool'] WHERE device_id=$1`, device)
	for _, bad := range []string{`ARRAY['']`, `ARRAY[NULL]::text[]`, `NULL`} {
		if _, err := app.Exec(ctx, `UPDATE device_details SET tags=`+bad+` WHERE device_id=$1`, device); !errors.As(err, &pgErr) || (pgErr.Code != "23514" && pgErr.Code != "23502") {
			t.Fatalf("tags %s = %v, want a constraint violation", bad, err)
		}
	}
	if _, err := app.Exec(ctx, auditSQL, actor, device, `{"schemaVersion":1,"source":"console","fields":["tags"],"tags":["loan pool"]}`); !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("audit with raw tag values = %v, want CHECK violation", err)
	}
}
