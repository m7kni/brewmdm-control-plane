package testdb_test

import (
	"context"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestHarnessSeparatesApplicationAndMigrationAuthority(t *testing.T) {
	harness := testdb.Start(t)
	ctx := context.Background()

	var migrationUser, applicationUser string
	if err := harness.MigrationPool().QueryRow(ctx, "SELECT current_user").Scan(&migrationUser); err != nil {
		t.Fatalf("migration current_user: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT current_user").Scan(&applicationUser); err != nil {
		t.Fatalf("application current_user: %v", err)
	}
	if migrationUser == applicationUser {
		t.Fatalf("migration and application authority collapsed to %q", migrationUser)
	}

	if _, err := harness.ApplicationPool().Exec(ctx, "CREATE TABLE must_be_denied (value integer)"); err == nil {
		t.Fatal("restricted application role created a table")
	}
}

// TestHarnessReusesOneClusterWithoutResidue pins both halves of the contract
// that lets Start share a container: the second Start must land on the same
// PostgreSQL instance, and it must hand back a database with nothing at all
// left from the first. A test that only passes because it ran first is worse
// than a slow test.
func TestHarnessReusesOneClusterWithoutResidue(t *testing.T) {
	first := testdb.Start(t)
	ctx := context.Background()

	var firstBoot time.Time
	if err := first.AdminPool().QueryRow(ctx, "SELECT pg_postmaster_start_time()").Scan(&firstBoot); err != nil {
		t.Fatalf("first postmaster start time: %v", err)
	}

	for _, statement := range []string{
		"CREATE TABLE residue (id bigserial PRIMARY KEY, value text NOT NULL)",
		"CREATE INDEX residue_value_idx ON residue (value)",
		"CREATE VIEW residue_view AS SELECT id FROM residue",
		"CREATE TYPE residue_state AS ENUM ('open', 'closed')",
		"CREATE SEQUENCE residue_counter",
		"CREATE FUNCTION residue_answer() RETURNS integer LANGUAGE sql AS 'SELECT 1'",
		"INSERT INTO residue (value) VALUES ('leftover')",
		"SELECT nextval('residue_counter')",
		"GRANT SELECT ON residue TO brewmdm_app",
	} {
		if _, err := first.MigrationPool().Exec(ctx, statement); err != nil {
			t.Fatalf("seed residue %q: %v", statement, err)
		}
	}

	// Prove the census below can actually see residue before relying on it to
	// report none, so a query that silently stopped matching cannot pass as a
	// clean database.
	if seeded := censusOfPublicObjects(ctx, t, first); seeded.empty() {
		t.Fatalf("residue census is blind: seeded objects reported as %+v", seeded)
	}

	second := testdb.Start(t)

	var secondBoot time.Time
	if err := second.AdminPool().QueryRow(ctx, "SELECT pg_postmaster_start_time()").Scan(&secondBoot); err != nil {
		t.Fatalf("second postmaster start time: %v", err)
	}
	if !secondBoot.Equal(firstBoot) {
		t.Fatalf("second Start booted a new PostgreSQL instance (%s then %s)", firstBoot, secondBoot)
	}

	if reused := censusOfPublicObjects(ctx, t, second); !reused.empty() {
		t.Fatalf("residue after reuse: %+v", reused)
	}

	// Reset must also have put the authority split back, not merely emptied the
	// schema: the recreated public schema is a fresh object with fresh grants.
	if _, err := second.MigrationPool().Exec(ctx, "CREATE TABLE rebuilt (value integer)"); err != nil {
		t.Fatalf("migration role lost authority over the reused schema: %v", err)
	}
	if _, err := second.ApplicationPool().Exec(ctx, "CREATE TABLE must_be_denied (value integer)"); err == nil {
		t.Fatal("application role gained create authority over the reused schema")
	}
	if _, err := second.DeliveryPool().Exec(ctx, "SELECT count(*) FROM rebuilt"); err == nil {
		t.Fatal("delivery role inherited a grant the first harness made")
	}
}

// census counts everything a test could leave behind that DROP SCHEMA public
// CASCADE is expected to remove, plus the cluster-wide kinds it would not.
type census struct {
	Relations    int
	Types        int
	Routines     int
	Schemas      int
	Extensions   int
	LargeObjects int
}

func (c census) empty() bool {
	return c == census{}
}

func censusOfPublicObjects(ctx context.Context, t *testing.T, harness *testdb.Harness) census {
	t.Helper()
	var counted census
	if err := harness.AdminPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public'),
		(SELECT count(*) FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE n.nspname = 'public'),
		(SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public'),
		(SELECT count(*) FROM pg_namespace WHERE nspname <> 'public' AND nspname <> 'information_schema' AND nspname NOT LIKE 'pg\_%'),
		(SELECT count(*) FROM pg_extension WHERE extname <> 'plpgsql'),
		(SELECT count(*) FROM pg_largeobject_metadata)`).
		Scan(&counted.Relations, &counted.Types, &counted.Routines, &counted.Schemas, &counted.Extensions, &counted.LargeObjects); err != nil {
		t.Fatalf("census of public objects: %v", err)
	}
	return counted
}
