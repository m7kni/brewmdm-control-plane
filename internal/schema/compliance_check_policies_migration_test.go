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

// The compliance check policy step (#1590) is migration 154, applied to the exact schema its predecessor
// produced.
const (
	complianceCheckPolicyMigrationID         = "154"
	complianceCheckPolicySnapshotPredecessor = "0186b1cd843e29d7f0cd54fda65a3091f6c52358d69b67581bd49727bbdcc477"
)

func TestComplianceCheckPolicyMigrationFromExactPredecessor(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == complianceCheckPolicyMigrationID })
	if index < 0 {
		t.Fatalf("migration %s is missing", complianceCheckPolicyMigrationID)
	}
	if step := current.Steps[index]; step.FromDigest != complianceCheckPolicySnapshotPredecessor {
		t.Fatalf("migration %s starts from %s, want %s", step.ID, step.FromDigest, complianceCheckPolicySnapshotPredecessor)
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

	tables := func() int {
		var count int
		if err := migration.QueryRow(ctx, `SELECT count(*) FROM pg_class WHERE relname IN ('compliance_check_policies','compliance_check_policy_revisions','compliance_check_policy_groups')`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	if tables() != 0 {
		t.Fatal("the predecessor already has the check policy tables")
	}
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if tables() != 3 {
		t.Fatalf("the step added %d tables, want 3", tables())
	}
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}

	owner, policy := uuid.New(), uuid.New()
	if _, err := migration.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, owner); err != nil {
		t.Fatal(err)
	}
	insert := func(id uuid.UUID, name, platform string) error {
		_, err := app.Exec(ctx, `INSERT INTO compliance_check_policies(id,name,platform,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,$3,1,$4,clock_timestamp(),clock_timestamp())`, id, name, platform, owner)
		return err
	}
	if err := insert(policy, "Laptops", "macos"); err != nil {
		t.Fatalf("a valid policy was refused: %v", err)
	}
	wantCode := func(err error, code string) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != code {
			t.Fatalf("got %v, want SQLSTATE %s", err, code)
		}
	}
	wantCode(insert(uuid.New(), "laptops", "macos"), "23505")
	wantCode(insert(uuid.New(), "Other platform name is free", "linux"), "23514")
	wantCode(insert(uuid.New(), " padded", "ios"), "23514")
	if err := insert(uuid.New(), "LAPTOPS", "ios"); err != nil {
		t.Fatalf("the same name on another platform was refused: %v", err)
	}
	revision := func(rules, groups string, retired bool) error {
		_, err := app.Exec(ctx, `INSERT INTO compliance_check_policy_revisions(policy_id,revision,name,rule_ids,group_ids,platform_policy_version,retired,changed_by_user_id,changed_at) VALUES($1,1,'Laptops',`+rules+`,`+groups+`,2,$2,$3,clock_timestamp())`, policy, retired, owner)
		return err
	}
	wantCode(revision("'{}'::text[]", "'{}'::uuid[]", false), "23514")
	wantCode(revision("'{firewall}'::text[]", "ARRAY[gen_random_uuid()]", true), "23514")
	if err := revision("'{firewall}'::text[]", "'{}'::uuid[]", false); err != nil {
		t.Fatalf("a valid revision was refused: %v", err)
	}
	if _, err := app.Exec(ctx, `UPDATE compliance_check_policy_revisions SET name = 'x'`); err == nil {
		t.Fatal("a revision was updated")
	}
	if _, err := app.Exec(ctx, `DELETE FROM compliance_check_policies`); err == nil {
		t.Fatal("a policy was deleted")
	}
}
