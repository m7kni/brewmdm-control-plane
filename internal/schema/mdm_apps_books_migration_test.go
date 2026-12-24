package schema_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
)

// 052 must start at the exact published 051 shape, which has no Apps tables.
// Preserve an accepted target's immutable revision and exact executable grant,
// the complete source movement history, and the existing credential/bindings.
func TestAppsBooksMigration052ExtendsExact051FenceAndPreservesGrants(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == "052" {
			index = i
			break
		}
	}
	if index < 1 || current.Steps[index-1].ID != "051" {
		t.Fatal("052 requires immutable051 immediately before it")
	}
	prior := fpSnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	const predecessor = "d7d20e1c9b17ff56dded73e250ed4a18b323a67a821fca0dee9fc71ecc5502f3"
	if prior.HexDigest() != predecessor || current.Steps[index-1].ToDigest != predecessor || target.HexDigest() != current.Steps[index].ToDigest || bytes.Contains(prior.SQL, []byte("CREATE TABLE mdm_apps_books_units")) {
		t.Fatal("052 predecessor is not the exact pre-Apps 051 schema")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	fixture := fpSeedCustodyAndBindings(ctx, t, h)
	actor, credential, preview, publication := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	workload, revision, grant, generation := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	seed := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,role) VALUES($1,'owner')`, []any{actor}},
		{`INSERT INTO mdm_cohort_previews(id,actor_user_id,session_id,request,source_digest,decisions,created_at,expires_at,source_snapshot) VALUES($1,$2,$3,'{}',sha256('migration052'::bytea),'{}',clock_timestamp(),clock_timestamp()+interval '1 hour',pg_current_snapshot())`, []any{preview, actor, uuid.New()}},
		{`INSERT INTO mdm_cohort_publications(id,preview_id,actor_user_id,session_id,published_at,credential_id) VALUES($1,$2,$3,$4,clock_timestamp(),$5)`, []any{publication, preview, actor, uuid.New(), credential}},
		{`INSERT INTO mdm_cohort_desired_revisions(id,publication_id,workload_id,kind,revision,body) VALUES($1,$2,$3,'declaration','retained052',jsonb_build_object('proposal',jsonb_build_object('id',($3::uuid)::text,'kind','declaration','revision','retained052')))`, []any{revision, publication, workload}},
		{`INSERT INTO mdm_cohort_desired_heads(workload_id,revision_id,publication_id) VALUES($1,$2,$3)`, []any{workload, revision, publication}},
		{`INSERT INTO mdm_cohort_outbox(id,revision_id,enrolment_id,authentication_generation,desired_present,state,updated_at,workload_id) VALUES($1,$2,$3,$4,true,'pending',clock_timestamp(),$5)`, []any{grant, revision, fixture.DeviceEnrolmentID, generation, workload}},
		{`INSERT INTO mdm_cohort_target_heads(workload_id,enrolment_id,effective_revision_id,authority_outbox_id,authentication_generation,desired_present) VALUES($1,$2,$3,$4,$5,true)`, []any{workload, fixture.DeviceEnrolmentID, revision, grant, generation}},
	}
	for _, statement := range seed {
		if _, err = h.ApplicationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	retained := func() string {
		t.Helper()
		var rows string
		err := h.ApplicationPool().QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM mdm_cohort_previews r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM mdm_cohort_publications r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM mdm_cohort_desired_revisions r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.workload_id) FROM mdm_cohort_desired_heads r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM mdm_cohort_outbox r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.workload_id,r.enrolment_id) FROM mdm_cohort_target_heads r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM mdm_cohort_source_movements r))::text`).Scan(&rows)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	before := retained()
	var oldRegistry, newRegistry []string
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT array_agg(source_name ORDER BY source_name COLLATE "C") FROM mdm_cohort_source_registry`).Scan(&oldRegistry); err != nil || len(oldRegistry) != 119 {
		t.Fatalf("051 registry=%d err=%v", len(oldRegistry), err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `SELECT lock_mdm_cohort_sources()`); err != nil {
		t.Fatalf("pre-Apps 051 fence missing relation: %v", err)
	}
	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("052 migrated catalogue differs from fresh exact052 catalogue")
	}
	fpAssertCustodyAndBindings(ctx, t, h, fixture)
	if retained() != before {
		t.Fatal("052 altered retained cohort revisions, exact target grants or movement history")
	}
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT array_agg(source_name ORDER BY source_name COLLATE "C") FROM mdm_cohort_source_registry`).Scan(&newRegistry); err != nil || len(newRegistry) != len(oldRegistry)+12 {
		t.Fatalf("052 registry=%d err=%v", len(newRegistry), err)
	}
	old := map[string]bool{}
	for _, name := range oldRegistry {
		old[name] = true
	}
	for _, name := range newRegistry {
		if !old[name] && name != "mdm_app_management_ownership" && !strings.HasPrefix(name, "mdm_apps_books_") {
			t.Fatalf("unexpected new source %s", name)
		}
		delete(old, name)
	}
	if len(old) != 0 {
		t.Fatalf("052 lost existing sources: %v", old)
	}
	var ledger, moved int
	if err = h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM brewmdm_schema_migrations WHERE id='052' AND from_digest=$1 AND to_digest=$2`, predecessor, target.HexDigest()).Scan(&ledger); err != nil || ledger != 1 {
		t.Fatalf("exact052 ledger=%d err=%v", ledger, err)
	}
	// The immutable 052 assertions above stay fixed when later migrations add
	// columns needed by current production writers.
	fpApply(ctx, t, h, current)
	unit, job := uuid.New(), uuid.New()
	var writer string
	if err = pgx.BeginFunc(ctx, h.ApplicationPool(), func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT pg_current_xact_id()::text`).Scan(&writer); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT lock_mdm_cohort_sources()`); err != nil {
			return err
		}
		if err := appsbooks.RegisterUnitTx(ctx, tx, appsbooks.Unit{ID: unit.String(), UID: "migration-" + unit.String(), MdmInfo: appsbooks.MdmInfo{ID: "fixture", Name: "BrewMDM", Metadata: "fixture"}}); err != nil {
			return err
		}
		return appsbooks.PrepareTx(ctx, tx, unit, job, appsbooks.Associate, []appsbooks.Assignment{{AdamID: "123456", PricingParam: "STDQ", SerialNumber: "migration-fixture"}})
	}); err != nil {
		t.Fatal(err)
	}
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_source_movements WHERE writer_xid=$1::xid8 AND source_name IN ('mdm_apps_books_units','mdm_apps_books_jobs','mdm_apps_books_job_assignments')`, writer).Scan(&moved); err != nil || moved != 3 {
		t.Fatalf("migrated application writers lack movement evidence: %d %v", moved, err)
	}
}
