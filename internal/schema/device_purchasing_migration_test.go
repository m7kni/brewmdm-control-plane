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

func TestDevicePurchasingMigrationPreservesDetailsAndClosedAudit(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return bytes.Contains(step.SQL, []byte("ADD COLUMN purchase_date date"))
	})
	if index < 1 {
		t.Fatal("missing purchase details migration after an immutable predecessor")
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
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix) VALUES($1,'Purchase fixture','test','active',$2,1,clock_timestamp(),'macos','/opt/homebrew')`, device, actor)
	exec(`INSERT INTO device_details(device_id,department,updated_by_user_id,updated_at) VALUES($1,'Fixture department',$2,clock_timestamp())`, device, actor)
	const auditSQL = `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('device.details.changed',$1,$2,clock_timestamp(),$3::jsonb)`
	const original = `{"schemaVersion":1,"source":"console","fields":["department"]}`
	const purchasing = `{"schemaVersion":1,"source":"console","fields":["leaseEnd","orderNumber","price","purchaseDate","supplier","warrantyEnd"]}`
	exec(auditSQL, actor, device, original)
	var pgErr *pgconn.PgError
	if _, err := app.Exec(ctx, auditSQL, actor, device, purchasing); !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("predecessor purchasing audit = %v, want CHECK violation", err)
	}

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if upgraded := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(upgraded, fresh) {
		t.Fatal("upgraded catalog differs from a fresh install")
	}
	var department string
	var unset, auditKept bool
	if err := app.QueryRow(ctx, `SELECT department,
		purchase_date IS NULL AND supplier IS NULL AND order_number IS NULL AND warranty_end IS NULL AND lease_end IS NULL AND purchase_price IS NULL,
		EXISTS (SELECT 1 FROM audit_events WHERE subject_id=$1 AND actor_user_id=$2 AND event_type='device.details.changed' AND data=$3::jsonb)
		FROM device_details WHERE device_id=$1`, device, actor, original).Scan(&department, &unset, &auditKept); err != nil || department != "Fixture department" || !unset || !auditKept {
		t.Fatalf("upgrade department=%q purchasing unset=%t audit kept=%t: %v", department, unset, auditKept, err)
	}
	exec(`UPDATE device_details SET purchase_date='2028-02-29',supplier='Fixture supplier',order_number='PO-TEST-1',warranty_end='2029-03-01',lease_end='2030-03-01',purchase_price=125.25 WHERE device_id=$1`, device)
	exec(auditSQL, actor, device, purchasing)
	if _, err := app.Exec(ctx, auditSQL, actor, device, `{"schemaVersion":1,"source":"console","fields":["price"],"price":"125.25"}`); !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("audit with raw purchase value = %v, want CHECK violation", err)
	}
}
