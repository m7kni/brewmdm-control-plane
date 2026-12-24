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

// The package category override audit step (#1100) is immutable migration 144,
// applied to the exact schema migration 143 produced.
const (
	packageTaxonomyOverrideMigrationID       = "144"
	packageTaxonomyOverridePredecessorDigest = "8559cbd7c79b7f4d5d4b20a0947682efc312a0022e3119edc9f66258225d0008"
	packageTaxonomyOverrideAuditClause       = "WHEN (event_type = 'package.taxonomy.override.changed'::text) THEN true"
)

// The step restates three shared audit_events checks and allows exactly one new
// clause in each; an upgrade must accept the event a predecessor refused.
func TestPackageTaxonomyOverrideAuditMigrationAddsExactlyOneClause(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == packageTaxonomyOverrideMigrationID })
	if index < 0 {
		t.Fatalf("migration %s is missing", packageTaxonomyOverrideMigrationID)
	}
	if step := current.Steps[index]; step.FromDigest != packageTaxonomyOverridePredecessorDigest {
		t.Fatalf("migration %s starts from %s, want %s", step.ID, step.FromDigest, packageTaxonomyOverridePredecessorDigest)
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
	restated := []string{"audit_events_event_type_check", "audit_events_actor_subject_check", "audit_events_check"}
	definitions := func() map[string]string {
		t.Helper()
		out := make(map[string]string, len(restated))
		for _, name := range restated {
			var definition string
			if err := migration.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'public.audit_events'::regclass AND conname = $1`, name).Scan(&definition); err != nil {
				t.Fatalf("read %s: %v", name, err)
			}
			out[name] = definition
		}
		return out
	}
	before := definitions()
	actor := uuid.New()
	if _, err := migration.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor); err != nil {
		t.Fatal(err)
	}
	const data = `{"schemaVersion":1,"kind":"formula","packageIdentity":"homebrew/core/openssl","beforeTags":["security"],"afterTags":["databases"],"cleared":false}`
	insert := func() error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,occurred_at,data) VALUES('package.taxonomy.override.changed',$1,clock_timestamp(),$2::jsonb)`, actor, data)
		return err
	}
	var pgErr *pgconn.PgError
	if err := insert(); !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("predecessor must refuse the event with SQLSTATE 23514, got %v", err)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	after := definitions()
	for _, name := range restated {
		lines := strings.Split(after[name], "\n")
		kept := slices.DeleteFunc(slices.Clone(lines), func(line string) bool {
			return strings.TrimSpace(line) == packageTaxonomyOverrideAuditClause
		})
		if removed := len(lines) - len(kept); removed != 1 {
			t.Fatalf("%s carries the override clause on %d lines, want 1: %.300s", name, removed, after[name])
		}
		if carried := strings.Join(kept, "\n"); carried != before[name] {
			t.Fatalf("%s does not carry every predecessor clause unchanged", name)
		}
	}
	if err := insert(); err != nil {
		t.Fatalf("upgraded schema must accept the event: %v", err)
	}
}
