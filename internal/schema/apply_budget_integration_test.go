package schema_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// A pre-BEGIN budget must release an already acquired relation lock, not merely
// bound acquisition. The ceiling catches hangs, not a two-second wall-clock SLA.
func TestApplyBudgetReleasesAcquiredUsersLock(t *testing.T) {
	h := testdb.Start(t)
	paths, err := filepath.Glob("../../db/migrations/*_user_display_names.sql")
	if err != nil || len(paths) != 1 {
		t.Fatalf("display-name migration paths=%v err=%v", paths, err)
	}
	content, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.SplitN(string(content), "\n", 4)
	if len(parts) != 4 {
		t.Fatal("missing migration headers")
	}
	migrationSQL := parts[3]
	var auditSQL []byte
	for _, name := range []string{"000000000030_audit_outbox.sql", "000000000150_audit_event_vocabulary.sql"} {
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- fixed repository fixture names, not caller-controlled paths.
		if err != nil {
			t.Fatal(err)
		}
		auditSQL = append(auditSQL, content...)
	}
	constraintState := func(ctx context.Context) string {
		var state string
		if err := h.MigrationPool().QueryRow(ctx, `SELECT jsonb_agg(jsonb_build_array(conname,pg_get_expr(conbin,conrelid),convalidated) ORDER BY conname)::text FROM pg_constraint WHERE conrelid='audit_events'::regclass AND conname IN ('audit_events_event_type_check','audit_events_check','audit_events_actor_subject_check')`).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	var maximum time.Duration
	for run := 0; run < 5; run++ {
		h.Reset(t)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		old := sourceFromSQL(append(append(syntheticBaseSQL(), []byte("CREATE TABLE users (id uuid PRIMARY KEY);\n")...), auditSQL...))
		if err := appschema.Apply(ctx, h.MigrationPool(), old); err != nil {
			cancel()
			t.Fatal(err)
		}
		priorConstraints := constraintState(ctx)
		final := append(append([]byte(nil), old.SQL...), []byte(syntheticLedgerSQL()+migrationSQL)...)
		current := mustCurrentSource(t, final, old.Digest, []string{
			migrationSQL + syntheticLedgerSQL() + "SELECT pg_sleep(3);\n",
		})
		result := make(chan error, 1)
		go func() {
			result <- appschema.ApplyWithBounds(ctx, h.MigrationPool(), current, appschema.Bounds{Lock: 5 * time.Second, Statement: 60 * time.Second, Apply: 120 * time.Second})
		}()
		var age float64
		ticker := time.NewTicker(10 * time.Millisecond)
		acquired := false
		for !acquired {
			if err := h.MigrationPool().QueryRow(ctx, `SELECT COALESCE(max(EXTRACT(epoch FROM clock_timestamp()-a.xact_start)), -1)::float8 FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE l.relation='users'::regclass AND l.mode='AccessExclusiveLock' AND l.granted AND EXISTS (SELECT 1 FROM pg_locks al WHERE al.pid=l.pid AND al.relation='audit_events'::regclass AND al.mode='AccessExclusiveLock' AND al.granted)`).Scan(&age); err != nil {
				t.Fatal(err)
			}
			acquired = age >= 0
			if !acquired {
				select {
				case <-ticker.C:
				case err := <-result:
					t.Fatalf("migration finished before lock observation: %v", err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
		}
		ticker.Stop()
		began := time.Now().Add(-time.Duration(age * float64(time.Second)))
		reader := make(chan error, 1)
		auditReader := make(chan error, 1)
		go func() {
			var count int
			reader <- h.MigrationPool().QueryRow(ctx, "SELECT count(*) FROM users").Scan(&count)
		}()
		go func() {
			var count int
			auditReader <- h.MigrationPool().QueryRow(ctx, "SELECT count(*) FROM audit_events").Scan(&count)
		}()
		select {
		case err := <-reader:
			t.Fatalf("read was not blocked behind acquired lock: %v", err)
		case err := <-auditReader:
			t.Fatalf("audit read was not blocked behind acquired lock: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
		err := <-result
		if err == nil {
			cancel()
			t.Fatal("budgeted migration succeeded after holding users lock past 2s")
		}
		var timeout *pgconn.PgError
		if !errors.As(err, &timeout) || timeout.Code != "57014" {
			t.Fatalf("expected statement timeout, got %v", err)
		}
		if err := <-reader; err != nil {
			cancel()
			t.Fatalf("blocked users read did not complete: %v", err)
		}
		if err := <-auditReader; err != nil {
			t.Fatalf("blocked audit read did not complete: %v", err)
		}
		if got := constraintState(ctx); got != priorConstraints {
			t.Fatalf("audit prior constraints not restored: %s -> %s", priorConstraints, got)
		}
		elapsed := time.Since(began)
		if elapsed > maximum {
			maximum = elapsed
		}
		t.Logf("run=%d BEGIN-to-read-release=%s migration-error=%v", run+1, elapsed, err)
		if elapsed >= 10*time.Second {
			t.Fatal("lock-release hang ceiling exceeded")
		}
		assertStateDigest(ctx, t, h, old.HexDigest())
		assertNoRelation(ctx, t, h, "brewmdm_schema_migrations")
		var exists bool
		if err := h.MigrationPool().QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='users' AND column_name='display_name')").Scan(&exists); err != nil || exists {
			t.Fatalf("DDL rollback: exists=%v err=%v", exists, err)
		}
		cancel()
	}
	t.Logf("maximum BEGIN-to-read-release over 5 runs=%s; configured budget is not a wall-clock SLA", maximum)
}

// The budget directive bounds its own step only. The unmarked steps before and
// after the marked step together take longer than the 2s budget, so the chain
// succeeds only when they run outside the marked step's bounded transaction.
// Each step records the interruption budgets it ran under.
func TestApplyBudgetBoundsOnlyMarkedStep(t *testing.T) {
	h := testdb.Start(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	old := sourceFromSQL(append(syntheticBaseSQL(), []byte("CREATE TABLE users (id integer PRIMARY KEY);\n")...))
	if err := appschema.Apply(ctx, h.MigrationPool(), old); err != nil {
		t.Fatal(err)
	}
	record := func(step string) string {
		return fmt.Sprintf("INSERT INTO budget_seen VALUES ('%s', current_setting('lock_timeout'), current_setting('statement_timeout'), current_setting('transaction_timeout'));\n", step)
	}
	final := append(append([]byte(nil), old.SQL...), []byte(syntheticLedgerSQL()+"ALTER TABLE users ADD COLUMN name text;\n")...)
	current := mustCurrentSource(t, final, old.Digest, []string{
		syntheticLedgerSQL() + "CREATE TABLE budget_seen (step text PRIMARY KEY, lock text NOT NULL, statement text NOT NULL, transaction text NOT NULL);\n" + record("001") + "SELECT pg_sleep(0.75);\n",
		"-- brewmdm-transaction-budget: bounded\nALTER TABLE users ADD COLUMN name text;\n" + record("002"),
		record("003") + "SELECT pg_sleep(0.75);\n",
		record("004") + "SELECT pg_sleep(0.75);\n",
	})
	if err := appschema.ApplyWithBounds(ctx, h.MigrationPool(), current, appschema.Bounds{Lock: 5 * time.Second, Statement: 60 * time.Second, Apply: 120 * time.Second}); err != nil {
		t.Fatalf("unmarked steps around a marked step were bounded by its budget: %v", err)
	}
	assertMigrationState(ctx, t, h, current, 4)
	rows, err := h.MigrationPool().Query(ctx, "SELECT step, lock, statement, transaction FROM budget_seen ORDER BY step")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var step, lock, statement, transaction string
		if err := rows.Scan(&step, &lock, &statement, &transaction); err != nil {
			t.Fatal(err)
		}
		got = append(got, strings.Join([]string{step, lock, statement, transaction}, " "))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []string{"001 5s 1min 0", "002 250ms 1s 2s", "003 5s 1min 0", "004 5s 1min 0"}
	if strings.Join(got, "; ") != strings.Join(want, "; ") {
		t.Fatalf("per-step budgets = %q, want %q", got, want)
	}
}

// budgetStallTracer stalls the client before recording one step's ledger row,
// standing in for a starved host inside the marked step's own transaction.
type budgetStallTracer struct {
	step  string
	stall time.Duration
}

func (tracer *budgetStallTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "INSERT INTO public.brewmdm_schema_migrations") && len(data.Args) > 0 && data.Args[0] == tracer.step {
		time.Sleep(tracer.stall)
	}
	return ctx
}

func (*budgetStallTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// The marked step's own transaction keeps the 2s budget: every statement fits
// the 1s statement budget, but the transaction outlives 2s. PostgreSQL must
// terminate the dedicated session and roll back the marked step's DDL and ledger
// update, leaving the committed unmarked prefix as the walk-forward point.
func TestApplyBudgetTerminatesMarkedStep(t *testing.T) {
	h := testdb.Start(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	old := sourceFromSQL(append(syntheticBaseSQL(), []byte("CREATE TABLE users (id integer PRIMARY KEY);\n")...))
	if err := appschema.Apply(ctx, h.MigrationPool(), old); err != nil {
		t.Fatal(err)
	}
	final := append(append([]byte(nil), old.SQL...), []byte(syntheticLedgerSQL()+"ALTER TABLE users ADD COLUMN name text;\nCREATE TABLE after_marked (id integer);\n")...)
	current := mustCurrentSource(t, final, old.Digest, []string{
		syntheticLedgerSQL(),
		"-- brewmdm-transaction-budget: bounded\nALTER TABLE users ADD COLUMN name text; SELECT pg_sleep(0.75);\n",
		"CREATE TABLE after_marked (id integer);\n",
	})
	config := h.MigrationPool().Config()
	config.ConnConfig.Tracer = &budgetStallTracer{step: "002", stall: 1500 * time.Millisecond}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	err = appschema.ApplyWithBounds(ctx, pool, current, appschema.Bounds{Lock: 5 * time.Second, Statement: 60 * time.Second, Apply: 120 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "transaction timeout") {
		t.Fatalf("marked-step transaction termination: %v", err)
	}
	assertStateDigest(ctx, t, h, current.Steps[0].ToDigest)
	var ledgerRows int
	if err := h.MigrationPool().QueryRow(ctx, "SELECT count(*) FROM brewmdm_schema_migrations").Scan(&ledgerRows); err != nil || ledgerRows != 1 {
		t.Fatalf("ledger after marked-step termination: rows=%d err=%v", ledgerRows, err)
	}
	var exists bool
	if err := h.MigrationPool().QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='users' AND column_name='name')").Scan(&exists); err != nil || exists {
		t.Fatalf("marked-step DDL rollback: exists=%v err=%v", exists, err)
	}
	assertNoRelation(ctx, t, h, "after_marked")
	if err := h.MigrationPool().Ping(ctx); err != nil {
		t.Fatalf("application pool affected by dedicated session termination: %v", err)
	}
	// No automatic retry: the next start walks forward from the committed prefix.
	if err := appschema.Apply(ctx, h.MigrationPool(), current); err != nil {
		t.Fatalf("walk forward from committed prefix: %v", err)
	}
	assertMigrationState(ctx, t, h, current, 3)
}

// A whole-apply deadline shorter than the marked step's budget still wins and
// rolls back the marked step with its ledger update.
func TestApplyBudgetShorterApplyDeadlineWins(t *testing.T) {
	h := testdb.Start(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	old := sourceFromSQL(append(syntheticBaseSQL(), []byte("CREATE TABLE users (id integer PRIMARY KEY);\n")...))
	if err := appschema.Apply(ctx, h.MigrationPool(), old); err != nil {
		t.Fatal(err)
	}
	final := append(append([]byte(nil), old.SQL...), []byte(syntheticLedgerSQL()+"ALTER TABLE users ADD COLUMN name text;\n")...)
	current := mustCurrentSource(t, final, old.Digest, []string{
		"-- brewmdm-transaction-budget: bounded\n" + syntheticLedgerSQL() + "ALTER TABLE users ADD COLUMN name text; SELECT pg_sleep(0.75);\n",
		"SELECT pg_sleep(0.75);\n", "SELECT pg_sleep(0.75);\n",
	})
	err := appschema.ApplyWithBounds(ctx, h.MigrationPool(), current, appschema.Bounds{Lock: 5 * time.Second, Statement: 60 * time.Second, Apply: 300 * time.Millisecond})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("shorter whole-apply deadline must win: %v", err)
	}
	assertStateDigest(ctx, t, h, old.HexDigest())
	assertNoRelation(ctx, t, h, "brewmdm_schema_migrations")
	if err := h.MigrationPool().Ping(ctx); err != nil {
		t.Fatalf("application pool affected by dedicated session termination: %v", err)
	}
}

// Unmarked steps after a marked step still commit or roll back together.
func TestApplyBudgetLaterUnmarkedRunStaysAtomic(t *testing.T) {
	h := testdb.Start(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	old := sourceFromSQL(append(syntheticBaseSQL(), []byte("CREATE TABLE users (id integer PRIMARY KEY);\n")...))
	if err := appschema.Apply(ctx, h.MigrationPool(), old); err != nil {
		t.Fatal(err)
	}
	current := mustCurrentSource(t, syntheticFinalSQL("ALTER TABLE users ADD COLUMN name text;\nCREATE TABLE later_a (id integer);\n"), old.Digest, []string{
		syntheticLedgerSQL(),
		"-- brewmdm-transaction-budget: bounded\nALTER TABLE users ADD COLUMN name text;\n",
		"CREATE TABLE later_a (id integer);\n",
		"SELECT 1/0;\n",
	})
	if err := appschema.Apply(ctx, h.MigrationPool(), current); err == nil || !strings.Contains(err.Error(), "apply migration 004") {
		t.Fatalf("failing later step: %v", err)
	}
	assertStateDigest(ctx, t, h, current.Steps[1].ToDigest)
	var ledgerRows int
	if err := h.MigrationPool().QueryRow(ctx, "SELECT count(*) FROM brewmdm_schema_migrations").Scan(&ledgerRows); err != nil || ledgerRows != 2 {
		t.Fatalf("ledger after later-run failure: rows=%d err=%v", ledgerRows, err)
	}
	assertNoRelation(ctx, t, h, "later_a")
}

func TestApplyAlreadyAppliedBudgetDoesNotBoundLaterStep(t *testing.T) {
	h := testdb.Start(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	old := sourceFromSQL(syntheticBaseSQL())
	if err := appschema.Apply(ctx, h.MigrationPool(), old); err != nil {
		t.Fatal(err)
	}
	current := mustCurrentSource(t, syntheticFinalSQL("CREATE TABLE slow_success (id integer);\n"), old.Digest, []string{
		"-- brewmdm-transaction-budget: bounded\n" + syntheticLedgerSQL(),
		"SELECT pg_sleep(2.5); CREATE TABLE slow_success (id integer);\n",
	})
	seedPartialLedger(ctx, t, current, h)
	if err := appschema.Apply(ctx, h.MigrationPool(), current); err != nil {
		t.Fatalf("already-applied directive bounded unmarked pending step: %v", err)
	}
	assertMigrationState(ctx, t, h, current, 2)
}

func TestApplyInvalidBudgetFailsClosed(t *testing.T) {
	h := testdb.Start(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	old := sourceFromSQL(syntheticBaseSQL())
	if err := appschema.Apply(ctx, h.MigrationPool(), old); err != nil {
		t.Fatal(err)
	}
	current := mustCurrentSource(t, syntheticFinalSQL(""), old.Digest, []string{"-- brewmdm-transaction-budget: typo\n" + syntheticLedgerSQL()})
	if err := appschema.Apply(ctx, h.MigrationPool(), current); err == nil {
		t.Fatal("invalid budget directive accepted")
	}
	assertStateDigest(ctx, t, h, old.HexDigest())
	assertNoRelation(ctx, t, h, "brewmdm_schema_migrations")
}

// Observe actual BEGIN statements on both pooled and dedicated connections.
// Rejection after rollback would preserve data but violate the pre-BEGIN boundary.
type budgetBeginTracer struct{ begins atomic.Int32 }

func (tracer *budgetBeginTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(strings.ToLower(data.SQL), "begin") {
		tracer.begins.Add(1)
	}
	return ctx
}

func (*budgetBeginTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestApplyMalformedBudgetFormsFailClosedBeforeBegin(t *testing.T) {
	t.Parallel()
	const marker = "-- brewmdm-transaction-budget: bounded\n"
	for _, item := range []struct {
		name string
		body string
		line int
	}{
		{"blank_line", "\n" + marker, 5},
		{"indented", "  " + marker, 4},
		{"second_line", "SELECT 1;\n" + marker, 5},
		{"duplicate_displaced", "\n" + marker + marker, 5},
		{"mixed_case", "-- BrewMDM-Transaction-Budget: bounded\n", 4},
		{"bad_value_displaced", "  -- brewmdm-transaction-budget: unlimited\n", 4},
		{"duplicate_canonical_first", marker + marker, 5},
		{"bad_value_canonical", "-- brewmdm-transaction-budget: typo\n", 4},
		{"spacing", "-- brewmdm-transaction-budget : bounded\n", 4},
		{"non_comment", "SELECT 'brewmdm-transaction-budget';\n", 4},
		{"embedded_comment", "/* BREWMDM-TRANSACTION-BUDGET: bounded */\n", 4},
		{"canonical_then_late_token", marker + "SELECT 1;\n-- brewmdm-transaction-budget\n", 6},
	} {
		t.Run(item.name, func(t *testing.T) {
			h := startEmptyParallel(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			old := sourceFromSQL(syntheticBaseSQL())
			if err := appschema.Apply(ctx, h.MigrationPool(), old); err != nil {
				t.Fatal(err)
			}
			// A valid first step must not run before rejecting a malformed later step.
			current := mustCurrentSource(t, syntheticFinalSQL("CREATE TABLE budget_probe (id integer);\n"), old.Digest, []string{
				syntheticLedgerSQL(), item.body + "CREATE TABLE budget_probe (id integer);\n",
			})
			tracer := &budgetBeginTracer{}
			config := h.MigrationPool().Config()
			config.ConnConfig.Tracer = tracer
			pool, err := pgxpool.NewWithConfig(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			err = appschema.Apply(ctx, pool, current)
			if err == nil {
				t.Errorf("malformed budget accepted: migration applied (BEGIN count=%d)", tracer.begins.Load())
			} else if want := fmt.Sprintf("migration 002 line %d:", item.line); !strings.Contains(err.Error(), want) {
				t.Errorf("error %q must identify step and canonical-file line %q", err, want)
			}
			if n := tracer.begins.Load(); n != 0 {
				t.Errorf("malformed budget began a transaction: BEGIN count=%d", n)
			}
			assertStateDigest(ctx, t, h, old.HexDigest())
			assertNoRelation(ctx, t, h, "brewmdm_schema_migrations")
			assertNoRelation(ctx, t, h, "budget_probe")
		})
	}
}

func TestApplyNonBudgetedSlowStepSucceeds(t *testing.T) {
	h := testdb.Start(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	old := sourceFromSQL(syntheticBaseSQL())
	if err := appschema.Apply(ctx, h.MigrationPool(), old); err != nil {
		t.Fatal(err)
	}
	current := mustCurrentSource(t, syntheticFinalSQL("CREATE TABLE slow_success (id integer);\n"), old.Digest, []string{syntheticLedgerSQL() + "SELECT pg_sleep(2.5); CREATE TABLE slow_success (id integer);\n"})
	if err := appschema.Apply(ctx, h.MigrationPool(), current); err != nil {
		t.Fatalf("nonbudgeted 2.5s step: %v", err)
	}
	assertMigrationState(ctx, t, h, current, 1)
}

// Queue both starters after preflight. One applies the step. The other must
// verify the winner's ledger without executing the non-idempotent SQL again.
func TestApplyRechecksAConcurrentUpgrade(t *testing.T) {
	for _, tc := range []struct {
		name       string
		digestOnly bool
	}{{"same release", false}, {"digest without ledger", true}} {
		t.Run(tc.name, func(t *testing.T) {
			h := startEmptyParallel(t)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			base := sourceFromSQL(syntheticBaseSQL())
			pool := h.MigrationPool()
			if err := appschema.Apply(ctx, pool, base); err != nil {
				t.Fatal(err)
			}
			const ddl = "CREATE TABLE applied_once (id integer);\n"
			target := mustCurrentSource(t, syntheticFinalSQL(ddl), base.Digest, []string{
				"-- brewmdm-transaction-budget: bounded\n" + syntheticLedgerSQL(), ddl,
			})
			seedPartialLedger(ctx, t, target, h)
			gate, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = gate.Rollback(context.Background()) }()
			if _, err = gate.Exec(ctx, "SELECT pg_advisory_xact_lock($1,$2)", int32(0x4252), int32(0x574d)); err != nil {
				t.Fatal(err)
			}
			starters := 2
			if tc.digestOnly {
				starters = 1
			}
			done := make(chan error, starters)
			for range starters {
				go func() {
					done <- appschema.ApplyWithBounds(ctx, pool, target, appschema.Bounds{Lock: 15 * time.Second, Statement: 20 * time.Second, Apply: 30 * time.Second})
				}()
			}
			waitForMigrationStarters(ctx, t, gate, done, starters)
			if tc.digestOnly {
				if _, err := gate.Exec(ctx, "UPDATE brewmdm_schema_state SET digest=$1", target.HexDigest()); err != nil {
					t.Fatal(err)
				}
			}
			if err := gate.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if tc.digestOnly {
				if err := <-done; !errors.Is(err, appschema.ErrSchemaMismatch) {
					t.Fatalf("digest alone admitted a starter: %v", err)
				}
				assertNoRelation(ctx, t, h, "applied_once")
				return
			}
			for range starters {
				if err := <-done; err != nil {
					t.Errorf("same-release starter refused: %v", err)
				}
			}
			assertMigrationState(ctx, t, h, target, 2)
		})
	}
}

func waitForMigrationStarters(ctx context.Context, t *testing.T, gate pgx.Tx, done <-chan error, starters int) {
	t.Helper()
	for {
		var queued int
		if err := gate.QueryRow(ctx, `SELECT count(*) FROM pg_locks
 WHERE locktype='advisory' AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
 AND classid=$1 AND objid=$2 AND objsubid=2 AND NOT granted`, uint32(0x4252), uint32(0x574d)).Scan(&queued); err != nil {
			t.Fatal(err)
		}
		if queued == starters {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("starter exited before taking the migration lock: %v", err)
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// A ledger read can fail before returning rows or while reading them. A
// PostgreSQL lock refusal must reach startup with its original SQLSTATE.
func TestApplyReportsLedgerLockWait(t *testing.T) {
	h := startEmptyParallel(t)
	ctx := t.Context()
	target := mustCurrentSource(t, syntheticFinalSQL(""), sourceFromSQL(syntheticBaseSQL()).Digest, []string{syntheticLedgerSQL()})
	pool := h.MigrationPool()
	if err := appschema.Apply(ctx, pool, target); err != nil {
		t.Fatal(err)
	}
	block, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = block.Rollback(context.Background()) }()
	if _, err := block.Exec(ctx, "LOCK TABLE brewmdm_schema_migrations IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	err = appschema.ApplyWithBounds(ctx, pool, target, appschema.Bounds{Lock: 100 * time.Millisecond, Statement: 5 * time.Second, Apply: 15 * time.Second})
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "55P03" || errors.Is(err, appschema.ErrSchemaMismatch) {
		t.Fatalf("ledger lock wait = %v, want PostgreSQL 55P03", err)
	}
}

// The first image ends inside the second image's unmarked segment. Without
// the preflight guard, the second applies DDL under an obsolete plan.
func TestApplyRechecksPreflightDigest(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pool := h.MigrationPool()
	base := sourceFromSQL(syntheticBaseSQL())
	if err := appschema.Apply(ctx, pool, base); err != nil {
		t.Fatal(err)
	}
	const peerDDL = "CREATE TABLE peer_applied (id integer);\n"
	const finalDDL = "CREATE TABLE newer_only (id integer);\n"
	older := mustCurrentSource(t, syntheticFinalSQL(peerDDL), base.Digest, []string{
		"-- brewmdm-transaction-budget: bounded\n" + syntheticLedgerSQL(), peerDDL,
	})
	seedPartialLedger(ctx, t, older, h)
	final := sourceFromSQL(syntheticFinalSQL(peerDDL + finalDDL))
	files := fstest.MapFS{"003_step.sql": {Data: migrationFile("003", older.HexDigest(), final.HexDigest(), []byte(finalDDL))}}
	for _, step := range older.Steps {
		files[step.ID+"_step.sql"] = &fstest.MapFile{Data: migrationFile(step.ID, step.FromDigest, step.ToDigest, step.SQL)}
	}
	newer, err := appschema.WithMigrations(final, files)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = gate.Rollback(context.Background()) }()
	if _, err = gate.Exec(ctx, "SELECT pg_advisory_xact_lock($1,$2)", int32(0x4252), int32(0x574d)); err != nil {
		t.Fatal(err)
	}
	start := func(source appschema.Source, queued int) <-chan error {
		done := make(chan error, 1)
		go func() {
			done <- appschema.ApplyWithBounds(ctx, pool, source, appschema.Bounds{Lock: 15 * time.Second, Statement: 20 * time.Second, Apply: 30 * time.Second})
		}()
		waitForMigrationStarters(ctx, t, gate, done, queued)
		return done
	}
	first := start(older, 1)
	second := start(newer, 2)
	if err := gate.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if err := <-second; !errors.Is(err, appschema.ErrSchemaAdvanced) || errors.Is(err, appschema.ErrSchemaMismatch) {
		t.Errorf("newer image = %v, want schema advanced during preflight", err)
	}
	assertMigrationState(ctx, t, h, older, 2)
	assertNoRelation(ctx, t, h, "newer_only")
	if err := appschema.Apply(ctx, pool, newer); err != nil {
		t.Fatal(err)
	}
	assertMigrationState(ctx, t, h, newer, 3)
}
