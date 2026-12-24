package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestTransientBatchMigrationKeepsPendingAndCompletedRunEvidence(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return strings.Contains(string(step.SQL), "ADD COLUMN transient_batch_size bigint")
	})
	if index < 0 {
		t.Fatal("the transient batch migration is missing")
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
	migration, app := h.MigrationPool(), h.ApplicationPool()

	pending, completed, quota := uuid.New(), uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO maintenance_domain_runs (run_id, domain, scheduled_at, completed_at) VALUES
		    ($1, 'transient', clock_timestamp() - interval '1 hour', NULL),
		    ($2, 'transient', clock_timestamp() - interval '3 hours', clock_timestamp() - interval '2 hours'),
		    ($3, 'quota', clock_timestamp() - interval '1 hour', NULL)`, []any{pending, completed, quota}},
		{`INSERT INTO maintenance_domain_cursors (domain, next_due_at, overdue_at, run_id)
		  VALUES ('transient', clock_timestamp() - interval '1 hour', clock_timestamp() + interval '1 hour', $1)`, []any{pending}},
		{`INSERT INTO retention_maintenance_receipts (run_id, retention_class, policy_authority_revision,
		       policy_authority_fingerprint, cutoff_at, affected_count, completed_at)
		  SELECT run_id, 'transient-auth-device-state', 0, $3, scheduled_at - interval '1 day', 1, scheduled_at
		  FROM maintenance_domain_runs WHERE run_id IN ($1, $2)`, []any{pending, completed, bytes.Repeat([]byte{0x2a}, 32)}},
	} {
		if _, err := migration.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	const evidence = `SELECT jsonb_build_array(
	    (SELECT jsonb_agg(to_jsonb(r) - 'transient_batch_size' ORDER BY r.run_id) FROM maintenance_domain_runs r),
	    (SELECT jsonb_agg(to_jsonb(c) ORDER BY c.domain) FROM maintenance_domain_cursors c),
	    (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.run_id) FROM retention_maintenance_receipts r))::text`
	var before, after string
	if err := migration.QueryRow(ctx, evidence).Scan(&before); err != nil {
		t.Fatal(err)
	}

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	if err := migration.QueryRow(ctx, evidence).Scan(&after); err != nil || after != before {
		t.Fatalf("migration changed existing runs, cursors or receipts: %v", err)
	}
	var assigned int
	if err := app.QueryRow(ctx, `SELECT count(transient_batch_size) FROM maintenance_domain_runs`).Scan(&assigned); err != nil || assigned != 0 {
		t.Fatalf("assigned legacy batches = %d, %v; want no historical batch assignment", assigned, err)
	}
	var bound int64
	if err := app.QueryRow(ctx, `UPDATE maintenance_domain_runs SET transient_batch_size=5 WHERE run_id=$1 RETURNING transient_batch_size`, pending).Scan(&bound); err != nil || bound != 5 {
		t.Fatalf("application bound batch %d, %v; want 5", bound, err)
	}
	for _, bad := range []struct {
		run   uuid.UUID
		batch int64
	}{{pending, 0}, {quota, 5}} {
		_, err := app.Exec(ctx, `UPDATE maintenance_domain_runs SET transient_batch_size=$2 WHERE run_id=$1`, bad.run, bad.batch)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "maintenance_domain_runs_transient_batch_size_check" {
			t.Errorf("invalid batch %d: want the transient batch CHECK refusal, got %v", bad.batch, err)
		}
	}
}
