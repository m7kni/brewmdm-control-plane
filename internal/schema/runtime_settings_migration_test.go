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

// The persisted runtime settings step (#1566) is immutable migration 157,
// applied to the exact schema migration 156 produced.
const (
	runtimeSettingsMigrationID       = "157"
	runtimeSettingsPredecessorDigest = "8532a6d7febf7346095d37fd45049571626fe67a5e7b0b0b21f06b640e77cf5d"
	runtimeSettingsAuditClause       = "WHEN (event_type = 'settings.runtime.changed'::text) THEN true"
)

// The step creates runtime_settings, restates the three shared audit_events
// checks with exactly one new clause each, and adds the fact's own data check.
// An upgrade must match a fresh schema and accept the event a predecessor
// refused.
func TestRuntimeSettingsMigrationAddsTheStoreAndExactlyOneAuditClause(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == runtimeSettingsMigrationID })
	if index < 0 {
		t.Fatalf("migration %s is missing", runtimeSettingsMigrationID)
	}
	if step := current.Steps[index]; step.FromDigest != runtimeSettingsPredecessorDigest {
		t.Fatalf("migration %s starts from %s, want %s", step.ID, step.FromDigest, runtimeSettingsPredecessorDigest)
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
	var tables int
	if err := migration.QueryRow(ctx, `SELECT count(*) FROM pg_class WHERE relname = 'runtime_settings'`).Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("predecessor already has runtime_settings: %d, %v", tables, err)
	}
	actor, session := uuid.New(), uuid.New()
	if _, err := migration.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor); err != nil {
		t.Fatal(err)
	}
	insert := func() error {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,occurred_at,data) VALUES('settings.runtime.changed',$1,clock_timestamp(),jsonb_build_object('schemaVersion',1,'sessionId',$2::text,'key','advisory.providersEnabled','before',true,'after',false,'revision',1))`, actor, session)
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
			return strings.TrimSpace(line) == runtimeSettingsAuditClause
		})
		if removed := len(lines) - len(kept); removed != 1 {
			t.Fatalf("%s carries the runtime settings clause on %d lines, want 1: %.300s", name, removed, after[name])
		}
		if carried := strings.Join(kept, "\n"); carried != before[name] {
			t.Fatalf("%s does not carry every predecessor clause unchanged", name)
		}
	}
	if err := insert(); err != nil {
		t.Fatalf("upgraded schema must accept the event: %v", err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES('advisory.providersEnabled','false',1,$1,$2,clock_timestamp())`, actor, session); err != nil {
		t.Fatalf("upgraded schema must let the application store a setting: %v", err)
	}
}
