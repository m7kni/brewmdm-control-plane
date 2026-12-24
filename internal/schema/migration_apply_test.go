package schema_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestWithMigrationsParsesCanonicalChainAndClonesInputs(t *testing.T) {
	t.Parallel()

	finalSQL := []byte("CREATE TABLE final_shape (id integer PRIMARY KEY);\n")
	finalDigest := sha256.Sum256(finalSQL)
	oldDigest := sha256.Sum256([]byte("old-shape"))
	middleDigest := sha256.Sum256([]byte("middle-shape"))
	stepOneSQL := []byte("CREATE TABLE first_shape (id integer PRIMARY KEY);\n")
	stepTwoSQL := []byte("CREATE TABLE second_shape (id integer PRIMARY KEY);\n")
	files := fstest.MapFS{
		"embed.go":       {Data: []byte("package migrations\n")},
		"001_first.sql":  {Data: migrationFile("001", hexDigest(oldDigest), hexDigest(middleDigest), stepOneSQL)},
		"002_second.sql": {Data: migrationFile("002", hexDigest(middleDigest), hexDigest(finalDigest), stepTwoSQL)},
		"snapshots/" + hexDigest(oldDigest) + ".sql.gz": {Data: []byte("gzip bytes")},
	}
	originalSQL := append([]byte(nil), finalSQL...)
	source, err := appschema.WithMigrations(appschema.Source{SQL: finalSQL, Digest: finalDigest}, files)
	if err != nil {
		t.Fatalf("WithMigrations() error = %v", err)
	}
	finalSQL[0] = 'X'
	files["001_first.sql"].Data[0] = 'X'

	if string(source.SQL) != string(originalSQL) {
		t.Fatalf("Source.SQL was not cloned: %q", source.SQL)
	}
	if len(source.Steps) != 2 {
		t.Fatalf("len(Source.Steps) = %d, want 2", len(source.Steps))
	}
	if source.Steps[0].ID != "001" || source.Steps[1].ID != "002" {
		t.Fatalf("step ids = %q, %q", source.Steps[0].ID, source.Steps[1].ID)
	}
	if string(source.Steps[0].SQL) != string(stepOneSQL) || string(source.Steps[1].SQL) != string(stepTwoSQL) {
		t.Fatalf("step SQL was not parsed as the bytes after the three headers")
	}
	if source.Steps[0].Digest != sha256.Sum256(migrationFile("001", hexDigest(oldDigest), hexDigest(middleDigest), stepOneSQL)) {
		t.Fatal("step 001 digest does not cover the exact canonical file bytes")
	}
	if source.Steps[1].Digest != sha256.Sum256(migrationFile("002", hexDigest(middleDigest), hexDigest(finalDigest), stepTwoSQL)) {
		t.Fatal("step 002 digest does not cover the exact canonical file bytes")
	}
}

func TestWithMigrationsRejectsNonCanonicalChains(t *testing.T) {
	t.Parallel()

	finalSQL := []byte("CREATE TABLE final_shape (id integer PRIMARY KEY);\n")
	finalDigest := sha256.Sum256(finalSQL)
	oldDigest := sha256.Sum256([]byte("old-shape"))
	middleDigest := sha256.Sum256([]byte("middle-shape"))
	tests := []struct {
		name  string
		files fstest.MapFS
	}{
		{
			name: "header mismatch",
			files: fstest.MapFS{
				"001_first.sql":  {Data: migrationFile("002", hexDigest(oldDigest), hexDigest(middleDigest), []byte("SELECT 1;\n"))},
				"002_second.sql": {Data: migrationFile("002", hexDigest(middleDigest), hexDigest(finalDigest), []byte("SELECT 2;\n"))},
			},
		},
		{
			name: "gap",
			files: fstest.MapFS{
				"001_first.sql": {Data: migrationFile("001", hexDigest(oldDigest), hexDigest(middleDigest), []byte("SELECT 1;\n"))},
				"003_third.sql": {Data: migrationFile("003", hexDigest(middleDigest), hexDigest(finalDigest), []byte("SELECT 2;\n"))},
			},
		},
		{
			name: "fork",
			files: fstest.MapFS{
				"001_first.sql":  {Data: migrationFile("001", hexDigest(oldDigest), hexDigest(middleDigest), []byte("SELECT 1;\n"))},
				"002_second.sql": {Data: migrationFile("002", hexDigest(oldDigest), hexDigest(finalDigest), []byte("SELECT 2;\n"))},
			},
		},
		{
			name: "cycle",
			files: fstest.MapFS{
				"001_first.sql":  {Data: migrationFile("001", hexDigest(oldDigest), hexDigest(middleDigest), []byte("SELECT 1;\n"))},
				"002_second.sql": {Data: migrationFile("002", hexDigest(middleDigest), hexDigest(oldDigest), []byte("SELECT 2;\n"))},
			},
		},
		{
			name: "empty sql",
			files: fstest.MapFS{
				"001_first.sql":  {Data: migrationFile("001", hexDigest(oldDigest), hexDigest(middleDigest), nil)},
				"002_second.sql": {Data: migrationFile("002", hexDigest(middleDigest), hexDigest(finalDigest), []byte("SELECT 2;\n"))},
			},
		},
		{
			name: "unknown root file",
			files: fstest.MapFS{
				"001_first.sql":  {Data: migrationFile("001", hexDigest(oldDigest), hexDigest(middleDigest), []byte("SELECT 1;\n"))},
				"002_second.sql": {Data: migrationFile("002", hexDigest(middleDigest), hexDigest(finalDigest), []byte("SELECT 2;\n"))},
				"README.md":      {Data: []byte("not a migration")},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := appschema.WithMigrations(appschema.Source{SQL: finalSQL, Digest: finalDigest}, test.files); err == nil {
				t.Fatal("WithMigrations() accepted invalid migration layout")
			}
		})
	}
}

func TestApplyInterruptionBudgetsRefuseLocksAndRollback(t *testing.T) {
	h := testdb.Start(t)
	for _, kind := range []string{"advisory", "table", "earlier parent"} {
		t.Run(kind, func(t *testing.T) {
			h.Reset(t)
			ctx := context.Background()
			old := sourceFromSQL(syntheticBaseSQL())
			if err := appschema.Apply(ctx, h.MigrationPool(), old); err != nil {
				t.Fatal(err)
			}
			if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO preserved(id,value) VALUES (1,'keep')`); err != nil {
				t.Fatal(err)
			}
			current := mustCurrentSource(t, syntheticFinalSQL("CREATE TABLE budget_marker(value integer); CREATE INDEX budget_transient_idx ON budget_marker(value); ALTER TABLE preserved ADD CONSTRAINT budget_unique UNIQUE(id,value);"), old.Digest, []string{syntheticLedgerSQL() + "CREATE TABLE budget_marker(value integer); CREATE INDEX budget_transient_idx ON budget_marker(value);", "ALTER TABLE preserved ADD CONSTRAINT budget_unique UNIQUE(id,value);"})
			blocker, err := h.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "table" {
				_, err = blocker.Exec(ctx, `LOCK TABLE preserved IN ACCESS SHARE MODE`)
			} else {
				_, err = blocker.Exec(ctx, `SELECT pg_advisory_xact_lock($1,$2)`, int32(0x4252), int32(0x574d))
			}
			if err != nil {
				_ = blocker.Rollback(ctx)
				t.Fatal(err)
			}
			var releaseOnce sync.Once
			release := func() {
				releaseOnce.Do(func() {
					cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					_ = blocker.Rollback(cleanup)
				})
			}
			timer := time.AfterFunc(800*time.Millisecond, release)
			defer func() { timer.Stop(); release() }()
			applyCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			if kind == "earlier parent" {
				cancel()
				applyCtx, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
			}
			defer cancel()
			start := time.Now()
			err = appschema.ApplyWithBounds(applyCtx, h.MigrationPool(), current, appschema.Bounds{Lock: 200 * time.Millisecond, Statement: time.Second, Apply: time.Second})
			elapsed := time.Since(start)
			release()
			if kind == "earlier parent" {
				if !errors.Is(err, context.DeadlineExceeded) || elapsed >= 200*time.Millisecond {
					t.Fatalf("earlier parent deadline not honored: elapsed=%s err=%v", elapsed, err)
				}
			} else {
				var databaseError *pgconn.PgError
				if !errors.As(err, &databaseError) || databaseError.Code != "55P03" || elapsed >= 800*time.Millisecond {
					t.Fatalf("%s did not refuse before timed blocker release: elapsed=%s err=%v", kind, elapsed, err)
				}
				t.Logf("%s refusal SQLSTATE=%s elapsed=%s", kind, databaseError.Code, elapsed)
			}
			assertStateDigest(ctx, t, h, old.HexDigest())
			assertNoRelation(ctx, t, h, "brewmdm_schema_migrations")
			assertNoRelation(ctx, t, h, "budget_marker")
			assertNoRelation(ctx, t, h, "budget_transient_idx")
			var value string
			if err := h.MigrationPool().QueryRow(ctx, `SELECT value FROM preserved WHERE id=1`).Scan(&value); err != nil || value != "keep" {
				t.Fatalf("timeout lost data: %q %v", value, err)
			}
			// A fresh transaction must acquire both locks, proving cancellation
			// did not leave an aborted connection/orphan transaction holding them.
			cleanup, cancelCleanup := context.WithTimeout(ctx, 3*time.Second)
			defer cancelCleanup()
			tx, err := h.MigrationPool().Begin(cleanup)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(context.Background()) }()
			if _, err := tx.Exec(cleanup, `SELECT pg_advisory_xact_lock($1,$2)`, int32(0x4252), int32(0x574d)); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(cleanup, `LOCK TABLE preserved IN ACCESS EXCLUSIVE MODE`); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestApplyStatementBudgetRollsBackWrappedMigration(t *testing.T) {
	h := testdb.Start(t)
	ctx := context.Background()
	old := sourceFromSQL(syntheticBaseSQL())
	if err := appschema.Apply(ctx, h.MigrationPool(), old); err != nil {
		t.Fatal(err)
	}
	current := mustCurrentSource(t, syntheticFinalSQL("CREATE TABLE budget_marker(value integer);CREATE INDEX budget_transient_idx ON budget_marker(value);"), old.Digest, []string{syntheticLedgerSQL() + "CREATE TABLE budget_marker(value integer);CREATE INDEX budget_transient_idx ON budget_marker(value);", "SELECT pg_sleep(0.8);"})
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	start := time.Now()
	err := appschema.ApplyWithBounds(bounded, h.MigrationPool(), current, appschema.Bounds{Lock: time.Second, Statement: 200 * time.Millisecond, Apply: time.Second})
	elapsed := time.Since(start)
	var databaseError *pgconn.PgError
	if !errors.As(err, &databaseError) || databaseError.Code != "57014" || elapsed < 150*time.Millisecond || elapsed >= 800*time.Millisecond {
		t.Fatalf("wrapped statement did not refuse at injected 200-millisecond budget: elapsed=%s err=%v", elapsed, err)
	}
	t.Logf("statement refusal SQLSTATE=%s elapsed=%s", databaseError.Code, elapsed)
	assertStateDigest(ctx, t, h, old.HexDigest())
	assertNoRelation(ctx, t, h, "brewmdm_schema_migrations")
	assertNoRelation(ctx, t, h, "budget_marker")
	assertNoRelation(ctx, t, h, "budget_transient_idx")
}

func TestApplyOverallBudgetIncludesPoolAcquisition(t *testing.T) {
	h := testdb.Start(t)
	ctx := context.Background()
	old := sourceFromSQL(syntheticBaseSQL())
	if err := appschema.Apply(ctx, h.MigrationPool(), old); err != nil {
		t.Fatal(err)
	}
	config := h.MigrationPool().Config()
	config.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	held, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(held.Release) }
	timer := time.AfterFunc(800*time.Millisecond, release)
	defer func() { timer.Stop(); release() }()
	start := time.Now()
	err = appschema.ApplyWithBounds(ctx, pool, old, appschema.Bounds{Lock: time.Second, Statement: time.Second, Apply: 200 * time.Millisecond})
	elapsed := time.Since(start)
	release()
	if !errors.Is(err, context.DeadlineExceeded) || elapsed < 150*time.Millisecond || elapsed >= 800*time.Millisecond {
		t.Fatalf("overall budget omitted pool acquisition: elapsed=%s err=%v", elapsed, err)
	}
	t.Logf("overall pool refusal elapsed=%s err=%v", elapsed, err)
	assertStateDigest(ctx, t, h, old.HexDigest())
	assertNoRelation(ctx, t, h, "brewmdm_schema_migrations")
}

func TestApplyFreshMatchingAdoptionAndForwardPreserveData(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx := context.Background()
	oldSQL := syntheticBaseSQL()
	oldSource := sourceFromSQL(oldSQL)
	finalSQL := syntheticFinalSQL("CREATE TABLE migrated_one (value text NOT NULL);\nCREATE TABLE migrated_two (value integer NOT NULL);\n")
	current := mustCurrentSource(t, finalSQL, oldSource.Digest, []string{
		"CREATE TABLE brewmdm_schema_migrations (id text PRIMARY KEY, from_digest text NOT NULL, to_digest text NOT NULL, content_digest text NOT NULL, applied_at timestamptz NOT NULL DEFAULT clock_timestamp());\nCREATE TABLE migrated_one (value text NOT NULL);\n",
		"CREATE TABLE migrated_two (value integer NOT NULL);\n",
	})

	if err := appschema.Apply(ctx, harness.MigrationPool(), oldSource); err != nil {
		t.Fatalf("Apply(old source) error = %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, "INSERT INTO preserved (id, value) VALUES (1, 'keep')"); err != nil {
		t.Fatalf("seed preserved row: %v", err)
	}
	if err := appschema.Apply(ctx, harness.MigrationPool(), current); err != nil {
		t.Fatalf("Apply(current forward) error = %v", err)
	}
	assertMigrationState(ctx, t, harness, current, 2)
	var preserved string
	if err := harness.MigrationPool().QueryRow(ctx, "SELECT value FROM preserved WHERE id = 1").Scan(&preserved); err != nil {
		t.Fatalf("read preserved row after forward migration: %v", err)
	}
	if preserved != "keep" {
		t.Fatalf("preserved value = %q, want keep", preserved)
	}

	if err := appschema.Apply(ctx, harness.MigrationPool(), current); err != nil {
		t.Fatalf("Apply(current matching) error = %v", err)
	}
	assertMigrationState(ctx, t, harness, current, 2)

	harness.Reset(t)
	if err := appschema.Apply(ctx, harness.MigrationPool(), current); err != nil {
		t.Fatalf("Apply(current fresh) error = %v", err)
	}
	assertMigrationState(ctx, t, harness, current, 2)
	var migrated int
	if err := harness.MigrationPool().QueryRow(ctx, "SELECT count(*) FROM migrated_one").Scan(&migrated); err != nil {
		t.Fatalf("fresh migrated schema read-back: %v", err)
	}
	if migrated != 0 {
		t.Fatalf("fresh migrated_one row count = %d, want 0", migrated)
	}
}

func TestApplyRejectsUnknownTamperedMissingAndExtraLedgerPrefixes(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx := context.Background()
	oldSource := sourceFromSQL(syntheticBaseSQL())
	finalSQL := syntheticFinalSQL("CREATE TABLE migrated_one (value text NOT NULL);\nCREATE TABLE migrated_two (value integer NOT NULL);\n")
	current := mustCurrentSource(t, finalSQL, oldSource.Digest, []string{
		"CREATE TABLE brewmdm_schema_migrations (id text PRIMARY KEY, from_digest text NOT NULL, to_digest text NOT NULL, content_digest text NOT NULL, applied_at timestamptz NOT NULL DEFAULT clock_timestamp());\nCREATE TABLE migrated_one (value text NOT NULL);\n",
		"CREATE TABLE migrated_two (value integer NOT NULL);\n",
	})

	tests := []struct {
		name string
		seed func(t *testing.T, ctx context.Context, source appschema.Source, harness *testdb.Harness)
	}{
		{
			name: "unknown digest",
			seed: func(t *testing.T, ctx context.Context, source appschema.Source, harness *testdb.Harness) {
				seedPartialLedger(ctx, t, source, harness)
				if _, err := harness.MigrationPool().Exec(ctx, "UPDATE brewmdm_schema_state SET digest = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'"); err != nil {
					t.Fatalf("tamper unknown digest: %v", err)
				}
			},
		},
		{
			name: "tampered content digest",
			seed: func(t *testing.T, ctx context.Context, source appschema.Source, harness *testdb.Harness) {
				seedPartialLedger(ctx, t, source, harness)
				if _, err := harness.MigrationPool().Exec(ctx, "UPDATE brewmdm_schema_migrations SET content_digest = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb' WHERE id = '001'"); err != nil {
					t.Fatalf("tamper content digest: %v", err)
				}
			},
		},
		{
			name: "missing prefix row",
			seed: func(t *testing.T, ctx context.Context, source appschema.Source, harness *testdb.Harness) {
				seedPartialLedger(ctx, t, source, harness)
				if _, err := harness.MigrationPool().Exec(ctx, "DELETE FROM brewmdm_schema_migrations WHERE id = '001'"); err != nil {
					t.Fatalf("remove prefix row: %v", err)
				}
			},
		},
		{
			name: "extra prefix row",
			seed: func(t *testing.T, ctx context.Context, source appschema.Source, harness *testdb.Harness) {
				seedPartialLedger(ctx, t, source, harness)
				if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO brewmdm_schema_migrations (id, from_digest, to_digest, content_digest) VALUES ('999', 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd', 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee')`); err != nil {
					t.Fatalf("add extra prefix row: %v", err)
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			harness.Reset(t)
			if err := appschema.Apply(ctx, harness.MigrationPool(), oldSource); err != nil {
				t.Fatalf("Apply(old source): %v", err)
			}
			test.seed(t, ctx, current, harness)
			err := appschema.Apply(ctx, harness.MigrationPool(), current)
			if !errors.Is(err, appschema.ErrSchemaMismatch) {
				t.Fatalf("Apply() error = %v, want ErrSchemaMismatch", err)
			}
		})
	}
}

func TestApplyRejectsTamperedMigrationSourceAsSchemaMismatch(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx := context.Background()
	oldSource := sourceFromSQL(syntheticBaseSQL())
	if err := appschema.Apply(ctx, harness.MigrationPool(), oldSource); err != nil {
		t.Fatalf("Apply(old source): %v", err)
	}
	finalSQL := syntheticFinalSQL("CREATE TABLE migrated_one (value text NOT NULL);\n")
	current := mustCurrentSource(t, finalSQL, oldSource.Digest, []string{
		"CREATE TABLE brewmdm_schema_migrations (id text PRIMARY KEY, from_digest text NOT NULL, to_digest text NOT NULL, content_digest text NOT NULL, applied_at timestamptz NOT NULL DEFAULT clock_timestamp());\nCREATE TABLE migrated_one (value text NOT NULL);\n",
	})
	tampered := current
	tampered.Steps = append([]appschema.Step(nil), current.Steps...)
	tampered.Steps[0].SQL = append([]byte(nil), current.Steps[0].SQL...)
	tampered.Steps[0].SQL = append(tampered.Steps[0].SQL, []byte("\n-- tampered")...)
	if err := appschema.Apply(ctx, harness.MigrationPool(), tampered); !errors.Is(err, appschema.ErrSchemaMismatch) {
		t.Fatalf("Apply(tampered) error = %v, want ErrSchemaMismatch", err)
	}
	assertStateDigest(ctx, t, harness, oldSource.HexDigest())
	assertNoRelation(ctx, t, harness, "brewmdm_schema_migrations")
}

func TestApplyRollsBackPriorDDLAndLedgerOnTransactionControl(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx := context.Background()
	oldSource := sourceFromSQL(syntheticBaseSQL())
	controls := []struct {
		name string
		sql  string
	}{
		{name: "commit", sql: "CREATE TABLE transient_commit (value integer); COMMIT;"},
		{name: "rollback", sql: "CREATE TABLE transient_rollback (value integer); ROLLBACK;"},
		{name: "nested do", sql: "DO $$ BEGIN COMMIT; END $$;"},
		{name: "nested call", sql: "CREATE PROCEDURE nested_commit() LANGUAGE plpgsql AS $$ BEGIN COMMIT; END $$; CALL nested_commit();"},
	}
	for _, control := range controls {
		t.Run(control.name, func(t *testing.T) {
			harness.Reset(t)
			if err := appschema.Apply(ctx, harness.MigrationPool(), oldSource); err != nil {
				t.Fatalf("Apply(old source): %v", err)
			}
			if _, err := harness.MigrationPool().Exec(ctx, "INSERT INTO preserved (id, value) VALUES (1, 'keep')"); err != nil {
				t.Fatalf("seed preserved row: %v", err)
			}
			finalSQL := syntheticFinalSQL("CREATE TABLE transient_success (value integer);\n")
			current := mustCurrentSource(t, finalSQL, oldSource.Digest, []string{
				"CREATE TABLE brewmdm_schema_migrations (id text PRIMARY KEY, from_digest text NOT NULL, to_digest text NOT NULL, content_digest text NOT NULL, applied_at timestamptz NOT NULL DEFAULT clock_timestamp());\nCREATE TABLE migrated_one (value text NOT NULL);\n",
				control.sql,
			})
			err := appschema.Apply(ctx, harness.MigrationPool(), current)
			var postgresError *pgconn.PgError
			if !errors.As(err, &postgresError) || (postgresError.Code != "0A000" && postgresError.Code != "2D000") || !strings.Contains(err.Error(), "apply migration 002") {
				t.Fatalf("transaction control was not rejected inside migration batch: %v", err)
			}
			t.Logf("transaction control refused in batch: SQLSTATE %s, %s", postgresError.Code, postgresError.Message)
			assertStateDigest(ctx, t, harness, oldSource.HexDigest())
			assertNoRelation(ctx, t, harness, "brewmdm_schema_migrations")
			assertNoRelation(ctx, t, harness, "migrated_one")
			var preserved string
			if err := harness.MigrationPool().QueryRow(ctx, "SELECT value FROM preserved WHERE id = 1").Scan(&preserved); err != nil {
				t.Fatalf("read preserved row after rollback: %v", err)
			}
			if preserved != "keep" {
				t.Fatalf("preserved value after rollback = %q, want keep", preserved)
			}
		})
	}
}

func TestApplyRollsBackOnLaterSQLAndBookkeepingFailures(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx := context.Background()
	oldSource := sourceFromSQL(syntheticBaseSQL())
	ledgerInsertFailure := syntheticLedgerSQL() + `
CREATE FUNCTION fail_ledger_insert() RETURNS trigger
LANGUAGE plpgsql AS $trigger$
BEGIN
    RAISE EXCEPTION 'ledger insert failure';
END;
$trigger$;
CREATE TRIGGER fail_ledger_insert
BEFORE INSERT ON brewmdm_schema_migrations
FOR EACH ROW EXECUTE FUNCTION fail_ledger_insert();
CREATE TABLE migration_failure_marker (value integer NOT NULL);
`
	stateUpdateFailure := syntheticLedgerSQL() + `
CREATE FUNCTION fail_schema_state_update() RETURNS trigger
LANGUAGE plpgsql AS $trigger$
BEGIN
    RAISE EXCEPTION 'schema state update failure';
END;
$trigger$;
CREATE TRIGGER fail_schema_state_update
BEFORE UPDATE ON brewmdm_schema_state
FOR EACH ROW EXECUTE FUNCTION fail_schema_state_update();
CREATE TABLE migration_failure_marker (value integer NOT NULL);
`
	tests := []struct {
		name       string
		finalExtra string
		steps      []string
		wantError  string
		trigger    string
	}{
		{
			name: "later SQL",
			finalExtra: "CREATE TABLE migration_failure_marker (value integer NOT NULL);\n" +
				"CREATE TABLE migration_failure_later (value integer NOT NULL);\n",
			steps: []string{
				syntheticLedgerSQL() + "CREATE TABLE migration_failure_marker (value integer NOT NULL);\n",
				"CREATE TABLE migration_failure_later (value integer NOT NULL);\n" +
					"SELECT * FROM migration_failure_missing;\n",
			},
			wantError: "migration_failure_missing",
		},
		{
			name:       "ledger insert trigger",
			finalExtra: "CREATE FUNCTION fail_ledger_insert() RETURNS trigger LANGUAGE plpgsql AS $trigger$ BEGIN RAISE EXCEPTION 'ledger insert failure'; END; $trigger$;\nCREATE TRIGGER fail_ledger_insert BEFORE INSERT ON brewmdm_schema_migrations FOR EACH ROW EXECUTE FUNCTION fail_ledger_insert();\nCREATE TABLE migration_failure_marker (value integer NOT NULL);\n",
			steps:      []string{ledgerInsertFailure},
			wantError:  "ledger insert failure",
			trigger:    "fail_ledger_insert",
		},
		{
			name:       "schema state update trigger",
			finalExtra: "CREATE FUNCTION fail_schema_state_update() RETURNS trigger LANGUAGE plpgsql AS $trigger$ BEGIN RAISE EXCEPTION 'schema state update failure'; END; $trigger$;\nCREATE TRIGGER fail_schema_state_update BEFORE UPDATE ON brewmdm_schema_state FOR EACH ROW EXECUTE FUNCTION fail_schema_state_update();\nCREATE TABLE migration_failure_marker (value integer NOT NULL);\n",
			steps:      []string{stateUpdateFailure},
			wantError:  "schema state update failure",
			trigger:    "fail_schema_state_update",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			harness.Reset(t)
			if err := appschema.Apply(ctx, harness.MigrationPool(), oldSource); err != nil {
				t.Fatalf("Apply(old source): %v", err)
			}
			if _, err := harness.MigrationPool().Exec(ctx, "INSERT INTO preserved (id, value) VALUES (1, 'keep')"); err != nil {
				t.Fatalf("seed preserved row: %v", err)
			}
			current := mustCurrentSource(t, syntheticFinalSQL(test.finalExtra), oldSource.Digest, test.steps)
			err := appschema.Apply(ctx, harness.MigrationPool(), current)
			if err == nil {
				t.Fatal("Apply() accepted a migration that should fail")
			}
			if !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("Apply() error = %v, want substring %q", err, test.wantError)
			}
			assertStateDigest(ctx, t, harness, oldSource.HexDigest())
			assertNoRelation(ctx, t, harness, "brewmdm_schema_migrations")
			assertNoRelation(ctx, t, harness, "migration_failure_marker")
			assertNoRelation(ctx, t, harness, "migration_failure_later")
			if test.trigger != "" {
				assertNoTrigger(ctx, t, harness, test.trigger)
			}
			var preserved string
			if err := harness.MigrationPool().QueryRow(ctx, "SELECT value FROM preserved WHERE id = 1").Scan(&preserved); err != nil {
				t.Fatalf("read preserved row after rollback: %v", err)
			}
			if preserved != "keep" {
				t.Fatalf("preserved value after rollback = %q, want keep", preserved)
			}
		})
	}
}

func TestApplyExecutesMultipleStatementsAndDollarQuotedFunction(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx := context.Background()
	oldSource := sourceFromSQL(syntheticBaseSQL())
	if err := appschema.Apply(ctx, harness.MigrationPool(), oldSource); err != nil {
		t.Fatalf("Apply(old source): %v", err)
	}
	finalSQL := syntheticFinalSQL("CREATE TABLE function_values (value text NOT NULL);\nCREATE FUNCTION migration_answer() RETURNS text LANGUAGE sql AS $brewmdm$ SELECT 'O''Reilly'; $brewmdm$;\n")
	current := mustCurrentSource(t, finalSQL, oldSource.Digest, []string{
		"CREATE TABLE brewmdm_schema_migrations (id text PRIMARY KEY, from_digest text NOT NULL, to_digest text NOT NULL, content_digest text NOT NULL, applied_at timestamptz NOT NULL DEFAULT clock_timestamp());\nCREATE TABLE function_values (value text NOT NULL);\n-- COMMIT in a comment must stay ordinary SQL.\nINSERT INTO function_values (value) VALUES ('COMMIT'), ('ROLLBACK'); /* ROLLBACK */\nCREATE FUNCTION migration_answer() RETURNS text LANGUAGE sql AS $brewmdm$ SELECT 'O''Reilly'; $brewmdm$;\n",
	})
	if err := appschema.Apply(ctx, harness.MigrationPool(), current); err != nil {
		t.Fatalf("Apply(current) error = %v", err)
	}
	var count int
	if err := harness.MigrationPool().QueryRow(ctx, "SELECT count(*) FROM function_values").Scan(&count); err != nil {
		t.Fatalf("read multiple-statement table: %v", err)
	}
	if count != 2 {
		t.Fatalf("function_values count = %d, want 2", count)
	}
	var answer string
	if err := harness.MigrationPool().QueryRow(ctx, "SELECT migration_answer()").Scan(&answer); err != nil {
		t.Fatalf("call migrated function: %v", err)
	}
	if answer != "O'Reilly" {
		t.Fatalf("migration_answer() = %q, want O'Reilly", answer)
	}
	assertMigrationState(ctx, t, harness, current, 1)
}

func migrationFile(id, fromDigest, toDigest string, sql []byte) []byte {
	return []byte(fmt.Sprintf("-- brewmdm-migration: %s\n-- from-digest: %s\n-- to-digest: %s\n", id, fromDigest, toDigest) + string(sql))
}

func hexDigest(digest [sha256.Size]byte) string { return hex.EncodeToString(digest[:]) }

func sourceFromSQL(sql []byte) appschema.Source {
	return appschema.Source{SQL: append([]byte(nil), sql...), Digest: sha256.Sum256(sql)}
}

func syntheticBaseSQL() []byte {
	return []byte(`
CREATE TABLE brewmdm_schema_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    digest text NOT NULL,
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE brewmdm_instance_identity (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    instance_id text NOT NULL
);
INSERT INTO brewmdm_instance_identity (singleton, instance_id) VALUES (true, 'test-instance');
CREATE TABLE preserved (id integer PRIMARY KEY, value text NOT NULL);
`)
}

func syntheticFinalSQL(extra string) []byte {
	return []byte(string(syntheticBaseSQL()) + syntheticLedgerSQL() + extra)
}

func syntheticLedgerSQL() string {
	return "CREATE TABLE brewmdm_schema_migrations (id text PRIMARY KEY, from_digest text NOT NULL, to_digest text NOT NULL, content_digest text NOT NULL, applied_at timestamptz NOT NULL DEFAULT clock_timestamp());\n"
}

func mustCurrentSource(t *testing.T, finalSQL []byte, oldDigest [sha256.Size]byte, stepSQL []string) appschema.Source {
	t.Helper()
	finalDigest := sha256.Sum256(finalSQL)
	files := fstest.MapFS{}
	from := hexDigest(oldDigest)
	for index, sql := range stepSQL {
		to := hexDigest(finalDigest)
		if index != len(stepSQL)-1 {
			middle := sha256.Sum256([]byte(fmt.Sprintf("middle-%d-%s", index, string(sql))))
			to = hexDigest(middle)
		}
		id := fmt.Sprintf("%03d", index+1)
		files[id+"_step.sql"] = &fstest.MapFile{Data: migrationFile(id, from, to, []byte(sql))}
		from = to
	}
	source, err := appschema.WithMigrations(sourceFromSQL(finalSQL), files)
	if err != nil {
		t.Fatalf("WithMigrations(): %v", err)
	}
	return source
}

func seedPartialLedger(ctx context.Context, t *testing.T, source appschema.Source, harness *testdb.Harness) {
	t.Helper()
	step := source.Steps[0]
	if _, err := harness.MigrationPool().Exec(ctx, string(step.SQL)); err != nil {
		t.Fatalf("seed first migration SQL: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO brewmdm_schema_migrations (id, from_digest, to_digest, content_digest) VALUES ($1, $2, $3, $4)`, step.ID, step.FromDigest, step.ToDigest, hexDigest(step.Digest)); err != nil {
		t.Fatalf("seed first migration ledger row: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, "UPDATE brewmdm_schema_state SET digest = $1", step.ToDigest); err != nil {
		t.Fatalf("seed first migration state: %v", err)
	}
}

func assertMigrationState(ctx context.Context, t *testing.T, harness *testdb.Harness, source appschema.Source, wantRows int) {
	t.Helper()
	assertStateDigest(ctx, t, harness, source.HexDigest())
	var rows int
	if err := harness.MigrationPool().QueryRow(ctx, "SELECT count(*) FROM brewmdm_schema_migrations").Scan(&rows); err != nil {
		t.Fatalf("read migration ledger: %v", err)
	}
	if rows != wantRows {
		t.Fatalf("migration ledger rows = %d, want %d", rows, wantRows)
	}
	for index, step := range source.Steps {
		var id, from, to, content string
		if err := harness.MigrationPool().QueryRow(ctx, "SELECT id, from_digest, to_digest, content_digest FROM brewmdm_schema_migrations WHERE id = $1", step.ID).Scan(&id, &from, &to, &content); err != nil {
			t.Fatalf("read migration ledger %s: %v", step.ID, err)
		}
		if id != step.ID || from != step.FromDigest || to != step.ToDigest || content != hexDigest(step.Digest) {
			t.Fatalf("ledger row %d = (%s,%s,%s,%s), want (%s,%s,%s,%s)", index, id, from, to, content, step.ID, step.FromDigest, step.ToDigest, hexDigest(step.Digest))
		}
	}
}

func assertStateDigest(ctx context.Context, t *testing.T, harness *testdb.Harness, want string) {
	t.Helper()
	var got string
	if err := harness.MigrationPool().QueryRow(ctx, "SELECT digest FROM brewmdm_schema_state WHERE singleton").Scan(&got); err != nil {
		t.Fatalf("read schema state: %v", err)
	}
	if got != want {
		t.Fatalf("schema state digest = %q, want %q", got, want)
	}
}

func assertNoRelation(ctx context.Context, t *testing.T, harness *testdb.Harness, name string) {
	t.Helper()
	var exists bool
	if err := harness.MigrationPool().QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", "public."+name).Scan(&exists); err != nil {
		t.Fatalf("inspect relation %s: %v", name, err)
	}
	if exists {
		t.Fatalf("relation %s survived rollback", name)
	}
}

func assertNoTrigger(ctx context.Context, t *testing.T, harness *testdb.Harness, name string) {
	t.Helper()
	var exists bool
	if err := harness.MigrationPool().QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_trigger AS trigger_row
    JOIN pg_catalog.pg_class AS relation_row ON relation_row.oid = trigger_row.tgrelid
    JOIN pg_catalog.pg_namespace AS namespace_row ON namespace_row.oid = relation_row.relnamespace
    WHERE namespace_row.nspname = 'public' AND trigger_row.tgname = $1
)`, name).Scan(&exists); err != nil {
		t.Fatalf("inspect trigger %s: %v", name, err)
	}
	if exists {
		t.Fatalf("trigger %s survived rollback", name)
	}
}
