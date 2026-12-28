package testdb_test

import (
	"context"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// schemaSources returns the current schema twice: with its migration ledger,
// as db/schema.Source gives it, and without, as schema.Build gives it. They
// share a digest and differ only in whether a fresh apply writes the ledger.
func schemaSources(t *testing.T) (withLedger, withoutLedger appschema.Source) {
	t.Helper()
	withLedger, err := dbschema.Source()
	if err != nil {
		t.Fatalf("current schema source: %v", err)
	}
	if len(withLedger.Steps) == 0 {
		t.Fatal("current schema source carries no migration ledger, so the key cases below cannot differ")
	}
	withoutLedger = withLedger
	withoutLedger.Steps = nil
	return withLedger, withoutLedger
}

// minimalSource is the least a fresh apply accepts: the schema state and
// instance identity tables, with no grant on the public schema. The full
// schema re-grants USAGE on public to every role, which would hide a template
// whose public schema was prepared differently from Reset.
func minimalSource(t *testing.T) appschema.Source {
	t.Helper()
	source, err := appschema.Build(fstest.MapFS{"000000000000_minimal.sql": &fstest.MapFile{Data: []byte(`CREATE TABLE brewmdm_schema_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    digest text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE brewmdm_instance_identity (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    instance_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid()
);
INSERT INTO brewmdm_instance_identity (singleton) VALUES (true);
`)}})
	if err != nil {
		t.Fatalf("build minimal schema source: %v", err)
	}
	return source
}

func currentDatabase(ctx context.Context, t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	var name string
	if err := pool.QueryRow(ctx, "SELECT current_database()").Scan(&name); err != nil {
		t.Fatalf("current_database: %v", err)
	}
	return name
}

func harnessPools(harness *testdb.Harness) map[string]*pgxpool.Pool {
	return map[string]*pgxpool.Pool{
		"admin":               harness.AdminPool(),
		"migration":           harness.MigrationPool(),
		"application":         harness.ApplicationPool(),
		"delivery":            harness.DeliveryPool(),
		"asset":               harness.AssetPool(),
		"receipt maintenance": harness.ReceiptMaintenancePool(),
	}
}

// templateDatabases lists the template databases StartWithSchema has built in
// this binary so far.
func templateDatabases(ctx context.Context, t *testing.T, harness *testdb.Harness) []string {
	t.Helper()
	rows, err := harness.AdminPool().Query(ctx, `SELECT datname FROM pg_database WHERE datname LIKE 'brewmdm\_t\_%' ORDER BY datname`)
	if err != nil {
		t.Fatalf("list template databases: %v", err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("read template databases: %v", err)
	}
	return names
}

// TestStartWithSchemaKeepsStartsAuthoritySplit holds a clone to the authority
// split TestHarnessReusesOneClusterWithoutResidue proves for Start.
func TestStartWithSchemaKeepsStartsAuthoritySplit(t *testing.T) {
	_, source := schemaSources(t)
	harness := testdb.StartWithSchema(t, source)
	ctx := context.Background()

	var migrationUser, applicationUser string
	if err := harness.MigrationPool().QueryRow(ctx, "SELECT current_user").Scan(&migrationUser); err != nil {
		t.Fatalf("migration current_user: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT current_user").Scan(&applicationUser); err != nil {
		t.Fatalf("application current_user: %v", err)
	}
	if migrationUser != "brewmdm_migration" || applicationUser != "brewmdm_app" {
		t.Fatalf("clone pools connect as migration=%q application=%q", migrationUser, applicationUser)
	}
	if _, err := harness.MigrationPool().Exec(ctx, "CREATE TABLE clone_authority (value integer)"); err != nil {
		t.Fatalf("migration role cannot create in the clone: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, "CREATE TABLE must_be_denied (value integer)"); err == nil {
		t.Fatal("application role created a table in the clone")
	}
	if _, err := harness.DeliveryPool().Exec(ctx, "SELECT count(*) FROM clone_authority"); err == nil {
		t.Fatal("delivery role holds a grant on a table the migration role just made")
	}
}

// TestStartWithSchemaStartsFromStartsPublicSchema compares the public schema's
// owner and grants, and the database grants, with a Start harness, so the
// clone cannot drift from what Reset builds.
func TestStartWithSchemaStartsFromStartsPublicSchema(t *testing.T) {
	ctx := context.Background()
	shape := func(harness *testdb.Harness) (string, string, string) {
		t.Helper()
		var owner, schemaACL, databaseACL string
		if err := harness.AdminPool().QueryRow(ctx, `
SELECT n.nspowner::regrole::text,
       (SELECT string_agg(a::text, ',' ORDER BY a::text) FROM unnest(n.nspacl) a),
       (SELECT string_agg(a::text, ',' ORDER BY a::text) FROM pg_database d, unnest(d.datacl) a WHERE d.datname = current_database())
FROM pg_namespace n WHERE n.nspname = 'public'`).Scan(&owner, &schemaACL, &databaseACL); err != nil {
			t.Fatalf("read public schema shape: %v", err)
		}
		return owner, schemaACL, databaseACL
	}
	started := testdb.Start(t)
	wantOwner, wantSchemaACL, wantDatabaseACL := shape(started)
	clone := testdb.StartWithSchema(t, minimalSource(t))
	gotOwner, gotSchemaACL, gotDatabaseACL := shape(clone)
	if gotOwner != wantOwner || gotSchemaACL != wantSchemaACL {
		t.Fatalf("clone public schema owner=%s acl=%s, Start gives owner=%s acl=%s", gotOwner, gotSchemaACL, wantOwner, wantSchemaACL)
	}
	// brewmdm_test's grants name the database owner by name; compare the role grants only.
	roleGrants := func(acl string) []string {
		var grants []string
		for _, entry := range strings.Split(acl, ",") {
			if strings.HasPrefix(entry, "brewmdm_") {
				grants = append(grants, entry[:strings.Index(entry, "/")])
			}
		}
		return grants
	}
	if got, want := roleGrants(gotDatabaseACL), roleGrants(wantDatabaseACL); !slices.Equal(got, want) || len(want) != 5 {
		t.Fatalf("clone database grants %v, Start gives %v", got, want)
	}
	var settings int
	if err := clone.AdminPool().QueryRow(ctx, `SELECT count(*) FROM pg_db_role_setting s JOIN pg_database d ON d.oid = s.setdatabase WHERE d.datname = current_database()`).Scan(&settings); err != nil {
		t.Fatalf("read clone database settings: %v", err)
	}
	if settings != 0 {
		t.Fatalf("clone carries %d per-database settings; a fresh database has none", settings)
	}
}

func TestFingerprintTemplateLifetime(t *testing.T) {
	ctx := t.Context()
	observer := testdb.StartEmpty(t)
	before := templateDatabases(ctx, t, observer)
	source := minimalSource(t)
	clone := testdb.NewSchemaCloner(t, source, 3)
	identity := func(t *testing.T, h *testdb.Harness) string {
		t.Helper()
		var id string
		if err := h.AdminPool().QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity`).Scan(&id); err != nil {
			t.Fatalf("read clone identity: %v", err)
		}
		return id
	}

	first := clone(t)
	want := identity(t, first)
	// The fresh control can finish and drop its clone before the last walk starts.
	t.Run("control", func(t *testing.T) {
		if identity(t, clone(t)) != want {
			t.Fatal("control did not share the baseline template")
		}
	})
	pending := templateDatabases(ctx, t, observer)
	last := clone(t)
	if identity(t, first) != want || identity(t, last) != want {
		t.Fatal("live walks lost their shared baseline identity")
	}
	if after := templateDatabases(ctx, t, observer); !slices.Equal(after, before) {
		t.Fatalf("fingerprint template retained after the last clone: before=%v after=%v", before, after)
	}
	if len(pending) != len(before)+1 {
		t.Fatalf("expected one pending template: before=%v pending=%v", before, pending)
	}
}

func TestSchemaClonerCleansUpUnusedQuota(t *testing.T) {
	source := minimalSource(t)
	cached := testdb.StartWithSchema(t, source)
	before := templateDatabases(t.Context(), t, cached)
	t.Run("partial", func(t *testing.T) {
		clone := testdb.NewSchemaCloner(t, source, 2)
		first := clone(t)
		if got := templateDatabases(t.Context(), t, first); len(got) != len(before)+1 {
			t.Fatalf("expected a private template alongside the cached one: %v", got)
		}
	})
	again := testdb.StartWithSchema(t, source)
	if got := templateDatabases(t.Context(), t, again); !slices.Equal(got, before) {
		t.Fatalf("owner cleanup changed the cached templates: before=%v after=%v", before, got)
	}
}

// TestStartWithSchemaClonesShareNothing makes an object in one clone and
// looks for it in a second clone made in the same binary.
func TestStartWithSchemaClonesShareNothing(t *testing.T) {
	_, source := schemaSources(t)
	ctx := context.Background()
	first := testdb.StartWithSchema(t, source)
	if _, err := first.MigrationPool().Exec(ctx, "CREATE TABLE only_in_first (value integer)"); err != nil {
		t.Fatalf("create table in first clone: %v", err)
	}
	if _, err := first.ApplicationPool().Exec(ctx, "INSERT INTO mdm_devices (device_channel_id, serial_number) VALUES ('only-in-first', 'SERIAL-FIRST')"); err != nil {
		t.Fatalf("insert row in first clone: %v", err)
	}
	second := testdb.StartWithSchema(t, source)
	if currentDatabase(ctx, t, first.AdminPool()) == currentDatabase(ctx, t, second.AdminPool()) {
		t.Fatal("two StartWithSchema calls returned the same database")
	}
	var tables, rows int
	if err := second.AdminPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relname = 'only_in_first'),
		(SELECT count(*) FROM mdm_devices WHERE device_channel_id = 'only-in-first')`).Scan(&tables, &rows); err != nil {
		t.Fatalf("look for the first clone's objects in the second: %v", err)
	}
	if tables != 0 || rows != 0 {
		t.Fatalf("second clone shares the first clone's objects: tables=%d rows=%d", tables, rows)
	}
}

// TestStartWithSchemaPoolsNameTheClone pins that every pool both connects to
// the clone and reports it in ConnString(), since tests rebuild DSNs from it.
func TestStartWithSchemaPoolsNameTheClone(t *testing.T) {
	_, source := schemaSources(t)
	harness := testdb.StartWithSchema(t, source)
	ctx := context.Background()
	clone := currentDatabase(ctx, t, harness.AdminPool())
	if clone == "brewmdm_test" || !strings.HasPrefix(clone, "brewmdm_c_") {
		t.Fatalf("admin pool is on %q, want a clone", clone)
	}
	for label, pool := range harnessPools(harness) {
		if label != "admin" && pool.Stat().TotalConns() != 0 {
			t.Errorf("clone opened %s connections before the first query", label)
		}
		if got := currentDatabase(ctx, t, pool); got != clone {
			t.Errorf("%s pool connects to %q, want %q", label, got, clone)
		}
		parsed, err := url.Parse(pool.Config().ConnString())
		if err != nil {
			t.Fatalf("%s pool ConnString does not parse: %v", label, err)
		}
		if parsed.Path != "/"+clone || pool.Config().ConnConfig.Database != clone {
			t.Errorf("%s pool ConnString path=%q ConnConfig.Database=%q, want both to name %q", label, parsed.Path, pool.Config().ConnConfig.Database, clone)
		}
	}
}

// TestStartWithSchemaTemplateRefusesConnections proves no test can reach, and
// so mutate, the template a clone is copied from.
func TestStartWithSchemaTemplateRefusesConnections(t *testing.T) {
	_, source := schemaSources(t)
	harness := testdb.StartWithSchema(t, source)
	ctx := context.Background()
	built := templateDatabases(ctx, t, harness)
	if len(built) == 0 {
		t.Fatal("StartWithSchema left no template database to inspect")
	}
	for _, name := range built {
		var isTemplate, allowsConnections bool
		if err := harness.AdminPool().QueryRow(ctx, `SELECT datistemplate, datallowconn FROM pg_database WHERE datname = $1`, name).Scan(&isTemplate, &allowsConnections); err != nil {
			t.Fatalf("read template %s flags: %v", name, err)
		}
		if !isTemplate || allowsConnections {
			t.Errorf("template %s has datistemplate=%v datallowconn=%v", name, isTemplate, allowsConnections)
		}
		target, err := url.Parse(harness.AdminPool().Config().ConnString())
		if err != nil {
			t.Fatalf("parse admin ConnString: %v", err)
		}
		target.Path = "/" + name
		conn, err := pgx.Connect(ctx, target.String())
		if err == nil {
			_ = conn.Close(ctx)
			t.Errorf("a superuser connected to template %s", name)
		} else if !strings.Contains(err.Error(), "is not currently accepting connections") {
			t.Errorf("connect to template %s failed for another reason: %v", name, err)
		}
	}
}

// TestStartWithSchemaKeysTemplatesByDigestAndLedger proves a repeated source
// reuses its template, the ledger form gets its own, and each clone holds the
// state a fresh apply of its own source leaves.
func TestStartWithSchemaKeysTemplatesByDigestAndLedger(t *testing.T) {
	withLedger, withoutLedger := schemaSources(t)
	ctx := context.Background()
	assertState := func(harness *testdb.Harness, source appschema.Source) {
		t.Helper()
		var digest string
		var ledgerRows int
		if err := harness.AdminPool().QueryRow(ctx, `SELECT digest, (SELECT count(*) FROM brewmdm_schema_migrations) FROM brewmdm_schema_state`).Scan(&digest, &ledgerRows); err != nil {
			t.Fatalf("read clone schema state: %v", err)
		}
		if digest != source.HexDigest() || ledgerRows != len(source.Steps) {
			t.Fatalf("clone schema state digest=%s ledger=%d, want digest=%s ledger=%d", digest, ledgerRows, source.HexDigest(), len(source.Steps))
		}
	}

	first := testdb.StartWithSchema(t, withoutLedger)
	assertState(first, withoutLedger)
	afterFirst := templateDatabases(ctx, t, first)

	again := testdb.StartWithSchema(t, withoutLedger)
	assertState(again, withoutLedger)
	if afterAgain := templateDatabases(ctx, t, again); !slices.Equal(afterAgain, afterFirst) {
		t.Fatalf("the same source built another template: before %v, after %v", afterFirst, afterAgain)
	}

	ledger := testdb.StartWithSchema(t, withLedger)
	assertState(ledger, withLedger)
	afterLedger := templateDatabases(ctx, t, ledger)
	if len(afterLedger) != len(afterFirst)+1 {
		t.Fatalf("the ledger form of the same digest did not get its own template: before %v, after %v", afterFirst, afterLedger)
	}
}

// TestStartWithSchemaDropsTheCloneAfterCleanup looks for a subtest's clone
// once the subtest, and so its cleanup, has finished.
func TestStartWithSchemaDropsTheCloneAfterCleanup(t *testing.T) {
	_, source := schemaSources(t)
	ctx := context.Background()
	observer := testdb.StartWithSchema(t, source)
	var clone string
	t.Run("clone", func(t *testing.T) {
		clone = currentDatabase(ctx, t, testdb.StartWithSchema(t, source).AdminPool())
	})
	if clone == "" {
		t.Fatal("the subtest recorded no clone")
	}
	var remaining int
	if err := observer.AdminPool().QueryRow(ctx, `SELECT count(*) FROM pg_database WHERE datname = $1`, clone).Scan(&remaining); err != nil {
		t.Fatalf("look for dropped clone: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("clone %s outlived its test's cleanup", clone)
	}
}

// TestStartWithSchemaRunsInParallel proves parallel tests can clone from the
// same template concurrently without tripping t.Setenv, PostgreSQL template
// lock contention (SQLSTATE 55006), or leaking rows across clones.
func TestStartWithSchemaRunsInParallel(t *testing.T) {
	source := minimalSource(t)
	for index := range 8 {
		workerID := strconv.Itoa(index)
		t.Run("worker_"+workerID, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			harness := testdb.StartWithSchema(t, source)
			marker := "parallel-worker-" + workerID
			if _, err := harness.MigrationPool().Exec(ctx, "CREATE TABLE parallel_probe (marker text NOT NULL)"); err != nil {
				t.Fatalf("create probe table: %v", err)
			}
			if _, err := harness.MigrationPool().Exec(ctx, "INSERT INTO parallel_probe (marker) VALUES ($1)", marker); err != nil {
				t.Fatalf("insert marker: %v", err)
			}
			var count int
			if err := harness.MigrationPool().QueryRow(ctx, "SELECT count(*) FROM parallel_probe WHERE marker <> $1", marker).Scan(&count); err != nil {
				t.Fatalf("check isolation: %v", err)
			}
			if count != 0 {
				t.Fatalf("clone saw %d foreign markers", count)
			}
		})
	}
}

// Stage all six full schemas before any worker can run. This reproduces the
// migration suite's reset wave without relying on six applies finishing at
// the same instant. The ledger-bearing template belongs to the key test.
func TestParallelFullSchemaResets(t *testing.T) {
	_, source := schemaSources(t)
	for index := range 6 {
		h := testdb.StartWithSchema(t, source)
		if before := censusOfPublicObjects(t.Context(), t, h); before.Relations == 0 {
			t.Fatal("empty reset fixture")
		}
		t.Run("reset_"+strconv.Itoa(index), func(t *testing.T) {
			t.Parallel()
			h.Reset(t)
			if after := censusOfPublicObjects(t.Context(), t, h); !after.empty() {
				t.Fatalf("residue after parallel reset: %+v", after)
			}
			if _, err := h.MigrationPool().Exec(t.Context(), "CREATE TABLE reset_probe (id integer)"); err != nil {
				t.Fatalf("recreate in isolated public schema: %v", err)
			}
		})
	}
}

// TestStartEmptyRunsInParallel proves StartEmpty provides isolated empty public
// schemas to parallel callers and drops each database when its subtest ends.
func TestStartEmptyRunsInParallel(t *testing.T) {
	observer := testdb.StartEmpty(t)
	created := make([]string, 4)
	t.Run("workers", func(t *testing.T) {
		for index := range created {
			workerID := strconv.Itoa(index)
			t.Run("worker_"+workerID, func(t *testing.T) {
				t.Parallel()
				ctx := context.Background()
				harness := testdb.StartEmpty(t)
				created[index] = currentDatabase(ctx, t, harness.AdminPool())
				if _, err := harness.MigrationPool().Exec(ctx, "CREATE TABLE empty_probe (worker text NOT NULL)"); err != nil {
					t.Fatalf("create empty probe table: %v", err)
				}
				if _, err := harness.MigrationPool().Exec(ctx, "INSERT INTO empty_probe (worker) VALUES ($1)", workerID); err != nil {
					t.Fatalf("insert worker marker: %v", err)
				}
			})
		}
	})
	ctx := context.Background()
	for _, dbName := range created {
		var remaining int
		if err := observer.AdminPool().QueryRow(ctx, `SELECT count(*) FROM pg_database WHERE datname = $1`, dbName).Scan(&remaining); err != nil {
			t.Fatalf("look for dropped empty database %s: %v", dbName, err)
		}
		if remaining != 0 {
			t.Fatalf("empty database %s outlived its subtest's cleanup", dbName)
		}
	}
}
