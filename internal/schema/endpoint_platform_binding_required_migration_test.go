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

func TestEndpointPlatformBindingRequiredMigration(t *testing.T) {
	ctx := t.Context()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	// Find the batched transition by its binding SQL, not by the latest step.
	requiresBinding := func(s appschema.Step) bool {
		return bytes.Contains(s.SQL, []byte("-- PostgreSQL refuses this step atomically if any endpoint lacks either value."))
	}
	index := slices.IndexFunc(current.Steps, requiresBinding)
	if index < 0 || slices.ContainsFunc(current.Steps[index+1:], requiresBinding) {
		t.Fatal("want exactly one endpoint platform binding transition in the migration chain")
	}
	prior := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}

	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	app := h.ApplicationPool()
	insert := func(name, status string, platform, prefix any) error {
		_, err := app.Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix, revoked_at)
			VALUES ($1, $2, 'test', $3, gen_random_uuid(), clock_timestamp(), $4, $5, CASE WHEN $3 = 'revoked' THEN clock_timestamp() END)`, uuid.New(), name, status, platform, prefix)
		return err
	}
	seed := func(name, status string, platform, prefix any) {
		t.Helper()
		if err := insert(name, status, platform, prefix); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}
	rows := func() string {
		t.Helper()
		var evidence string
		if err := app.QueryRow(ctx, `SELECT jsonb_agg(jsonb_build_array(e.xmin::text, to_jsonb(e)) ORDER BY e.id)::text FROM managed_endpoints AS e`).Scan(&evidence); err != nil {
			t.Fatal(err)
		}
		return evidence
	}
	assertNullability := func(want string) {
		t.Helper()
		for _, column := range []string{"platform", "homebrew_prefix"} {
			var nullable string
			var hasDefault bool
			err := h.MigrationPool().QueryRow(ctx, `SELECT is_nullable, column_default IS NOT NULL FROM information_schema.columns
				WHERE table_schema = 'public' AND table_name = 'managed_endpoints' AND column_name = $1`, column).Scan(&nullable, &hasDefault)
			if err != nil || nullable != want || hasDefault {
				t.Errorf("%s: nullable=%q want %q, default=%t want false, err=%v", column, nullable, want, hasDefault, err)
			}
		}
	}
	assertNotNullViolation := func(err error, wantColumn string) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23502" || pgErr.TableName != "managed_endpoints" || pgErr.ColumnName != wantColumn {
			t.Fatalf("want NOT NULL refusal on managed_endpoints.%s, got %v", wantColumn, err)
		}
	}

	seed("classified Mac", "active", "macos", "/opt/homebrew")
	seed("classified Linux", "active", "linux", "/home/linuxbrew/.linuxbrew")
	classified := rows()
	// The predecessor permits both NULL, and even a revoked row must refuse the step.
	const legacy = "unclassified predecessor"
	seed(legacy, "revoked", nil, nil)
	beforeRefusal := rows()
	assertNotNullViolation(appschema.Apply(ctx, h.MigrationPool(), target), "platform")
	assertMigrationState(ctx, t, h, prior, index)
	assertNullability("YES")
	if rows() != beforeRefusal {
		t.Fatal("refused migration changed endpoint rows")
	}

	// Remove only the synthetic obstruction; the migration itself must never do so.
	tag, err := h.MigrationPool().Exec(ctx, `DELETE FROM managed_endpoints WHERE name = $1`, legacy)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("remove synthetic obstruction: rows=%d err=%v", tag.RowsAffected(), err)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	assertNullability("NO")
	if rows() != classified {
		t.Fatal("successful migration changed or rewrote classified endpoint rows")
	}
	assertNotNullViolation(insert("missing platform", "active", nil, "/opt/homebrew"), "platform")
	assertNotNullViolation(insert("missing prefix", "active", "macos", nil), "homebrew_prefix")
	seed("classified new endpoint", "active", "macos", "/opt/homebrew")
}
