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

// The package adoption step is immutable migration 138, applied to the exact
// schema migration 137 produced.
const (
	packageAdoptionMigrationID          = "138"
	packageAdoptionPredecessorDigest    = "49bc5f13e406f070dbfa9987f5df5fa08a6f8ecddeb31e2f9dab19d2e57ff08a"
	packageAdoptionMigrationTableMarker = "CREATE TABLE homebrew_package_adoption_decisions"
)

// The package adoption step only adds tables: it must reach the fresh catalog,
// backfill nothing, and keep decisions append-only for the application role.
func TestPackageAdoptionMigrationMatchesFreshSchema(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return step.ID == packageAdoptionMigrationID
	})
	if index < 0 {
		t.Fatalf("migration %s is missing", packageAdoptionMigrationID)
	}
	if step := current.Steps[index]; step.FromDigest != packageAdoptionPredecessorDigest {
		t.Fatalf("migration %s starts from %s, want %s", step.ID, step.FromDigest, packageAdoptionPredecessorDigest)
	}
	for i, step := range current.Steps {
		if carries := bytes.Contains(step.SQL, []byte(packageAdoptionMigrationTableMarker)); carries != (i == index) {
			t.Fatalf("migration %s: carries the package adoption tables = %t, want %t", step.ID, carries, i == index)
		}
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	predecessor := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, predecessor)
	assertNoRelation(ctx, t, h, "homebrew_package_adoption_decisions")
	device := uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at) VALUES ($1,'adoption migration','test','active',gen_random_uuid(),clock_timestamp())`, device); err != nil {
		t.Fatal(err)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	app := h.ApplicationPool()
	var rows int
	if err := app.QueryRow(ctx, `SELECT (SELECT count(*) FROM homebrew_package_adoption_decisions)+(SELECT count(*) FROM homebrew_package_adoption_current)`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("expected application read access and no backfill: rows=%d err=%v", rows, err)
	}
	wantCode := func(err error, code string) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != code {
			t.Fatalf("expected SQLSTATE %s, got %v", code, err)
		}
	}
	decision := uuid.New()
	const insert = `INSERT INTO homebrew_package_adoption_decisions (id,device_id,kind,tap_key,token,effective_revision,observation_id,collected_at,decided_at,state,conflict,observed_versions,observed_taps)
 VALUES ($1,$2,'formula','homebrew/core','jq',1,gen_random_uuid(),clock_timestamp(),clock_timestamp(),$3,$4,'[]','[]')`
	if _, err := app.Exec(ctx, insert, decision, device, "absent", nil); err != nil {
		t.Fatal(err)
	}
	// Adoption must name a witnessed incarnation; a conflict must name its reason.
	_, err = app.Exec(ctx, insert, uuid.New(), device, "adopted", nil)
	wantCode(err, "23514")
	_, err = app.Exec(ctx, insert, uuid.New(), device, "conflict", nil)
	wantCode(err, "23514")
	_, err = app.Exec(ctx, `UPDATE homebrew_package_adoption_decisions SET state='adopted' WHERE id=$1`, decision)
	wantCode(err, "42501")
	_, err = app.Exec(ctx, `DELETE FROM homebrew_package_adoption_decisions WHERE id=$1`, decision)
	wantCode(err, "42501")
	_, err = h.MigrationPool().Exec(ctx, `UPDATE homebrew_package_adoption_decisions SET state='adopted' WHERE id=$1`, decision)
	if err == nil {
		t.Fatal("the owner role rewrote an adoption decision")
	}
	if _, err := app.Exec(ctx, `INSERT INTO homebrew_package_adoption_current (device_id,kind,tap_key,token,decision_id,confirmed_observation_id,confirmed_collected_at) VALUES ($1,'formula','homebrew/core','jq',$2,gen_random_uuid(),clock_timestamp())`, device, decision); err != nil {
		t.Fatal(err)
	}
	if tag, err := app.Exec(ctx, `DELETE FROM homebrew_package_adoption_current WHERE device_id=$1`, device); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("the application cannot drop a package from the current view: %v", err)
	}
	_, err = h.DeliveryPool().Exec(ctx, `SELECT id FROM homebrew_package_adoption_decisions`)
	wantCode(err, "42501")
}
