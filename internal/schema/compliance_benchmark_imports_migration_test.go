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

// The security benchmark import step (#370) applies to the exact patcher schema.
const (
	complianceBenchmarkImportMigrationID         = "188"
	complianceBenchmarkImportSnapshotPredecessor = "9061e8385912a535b4a5598c9093548739f40aaebfc6508f7f78f1ca017f7f3c"
)

func TestComplianceBenchmarkImportMigrationFromExactPredecessor(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == complianceBenchmarkImportMigrationID })
	if index < 0 {
		t.Fatalf("migration %s is missing", complianceBenchmarkImportMigrationID)
	}
	if step := current.Steps[index]; step.FromDigest != complianceBenchmarkImportSnapshotPredecessor {
		t.Fatalf("migration %s starts from %s, want %s", step.ID, step.FromDigest, complianceBenchmarkImportSnapshotPredecessor)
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

	exists := func() bool {
		var found bool
		if err := migration.QueryRow(ctx, `SELECT to_regclass('compliance_benchmark_imports') IS NOT NULL`).Scan(&found); err != nil {
			t.Fatal(err)
		}
		return found
	}
	if exists() {
		t.Fatal("the predecessor already has the benchmark import table")
	}
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !exists() {
		t.Fatal("the step added no table")
	}
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	for name, keys := range map[string]string{
		"compliance_benchmark_imports_history_idx":  "(imported_at DESC, id DESC)",
		"compliance_benchmark_imports_revision_idx": "(revision, version DESC)",
	} {
		var definition string
		if err := migration.QueryRow(ctx, `SELECT indexdef FROM pg_indexes WHERE schemaname = 'public' AND tablename = 'compliance_benchmark_imports' AND indexname = $1`, name).Scan(&definition); err != nil {
			t.Fatalf("index %s: %v", name, err)
		}
		if !strings.HasSuffix(definition, " USING btree "+keys) {
			t.Fatalf("index %s = %s, want btree %s", name, definition, keys)
		}
	}

	owner := uuid.New()
	if _, err := migration.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, owner); err != nil {
		t.Fatal(err)
	}
	policy := func(name string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		if _, err := app.Exec(ctx, `INSERT INTO compliance_check_policies(id,name,platform,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,'macos',1,$3,clock_timestamp(),clock_timestamp())`, id, name, owner); err != nil {
			t.Fatal(err)
		}
		if _, err := app.Exec(ctx, `INSERT INTO compliance_check_policy_revisions(policy_id,revision,name,rule_ids,group_ids,platform_policy_version,retired,changed_by_user_id,changed_at) VALUES($1,1,$2,'{firewall}','{}',3,false,$3,clock_timestamp())`, id, name, owner); err != nil {
			t.Fatal(err)
		}
		return id
	}
	first, second := policy("First"), policy("Second")
	insert := func(policy uuid.UUID, policyRevision, version int, revision string) error {
		_, err := app.Exec(ctx, `INSERT INTO compliance_benchmark_imports(id,baseline_id,version,revision,canonical,check_policy_id,check_policy_revision,imported_by_user_id,imported_at)
 VALUES(gen_random_uuid(),'baseline_1.0',$1,COALESCE(NULLIF($2,''),'sha256:'||encode(sha256('{}'::bytea),'hex')),'{}'::bytea,$3,$4,$5,clock_timestamp())`, version, revision, policy, policyRevision, owner)
		return err
	}
	wantCode := func(err error, code string) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != code {
			t.Fatalf("got %v, want SQLSTATE %s", err, code)
		}
	}
	// The identity is the digest of the stored bytes, the policy revision
	// exists, and a version and a policy are used once.
	wantCode(insert(first, 1, 1, "sha256:0000000000000000000000000000000000000000000000000000000000000000"), "23514")
	wantCode(insert(first, 2, 1, ""), "23503")
	wantCode(insert(first, 1, 0, ""), "23514")
	if err := insert(first, 1, 1, ""); err != nil {
		t.Fatalf("a valid import was refused: %v", err)
	}
	wantCode(insert(second, 1, 1, ""), "23505")
	wantCode(insert(first, 1, 2, ""), "23505")
	if err := insert(second, 1, 2, ""); err != nil {
		t.Fatalf("the next version was refused: %v", err)
	}
	_, updateErr := app.Exec(ctx, `UPDATE compliance_benchmark_imports SET version = 9`)
	wantCode(updateErr, "42501")
	_, deleteErr := app.Exec(ctx, `DELETE FROM compliance_benchmark_imports`)
	wantCode(deleteErr, "42501")
}
