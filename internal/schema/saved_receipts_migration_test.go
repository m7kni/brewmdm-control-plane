package schema_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Select by immutable migration identity, never by the largest fragment ordinal.
// In particular, 054 inserts fragment1022 before existing1023 and1024.
func savedReceiptStep(t *testing.T, id, previous, from string) (appschema.Source, appschema.Source, appschema.Source) {
	t.Helper()
	current := currentSchemaCached(t)
	for i, step := range current.Steps {
		if step.ID != id {
			continue
		}
		if i == 0 || current.Steps[i-1].ID != previous || step.FromDigest != from {
			t.Fatalf("%s is not based on exact %s", id, previous)
		}
		prior := fpSnapshotSource(t, current, i)
		target := current
		if i+1 < len(current.Steps) {
			target = fpSnapshotSource(t, current, i+1)
		}
		if prior.HexDigest() != from || target.HexDigest() != step.ToDigest {
			t.Fatalf("%s snapshot/target digest mismatch", id)
		}
		return prior, target, current
	}
	t.Fatalf("immutable migration %s is missing", id)
	return appschema.Source{}, appschema.Source{}, appschema.Source{}
}

func chainText(ctx context.Context, t *testing.T, pool *pgxpool.Pool, query string, args ...any) string {
	t.Helper()
	var result string
	if err := pool.QueryRow(ctx, query, args...).Scan(&result); err != nil {
		t.Fatal(err)
	}
	return result
}

// Keep the exact accepted revision, generation-bound target grant, source
// movement history, audit history and author configuration across both steps.
func seedSavedReceiptCustody(ctx context.Context, t *testing.T, h *testdb.Harness) (fpFixture, uuid.UUID, uuid.UUID) {
	t.Helper()
	fixture := fpSeedCustodyAndBindings(ctx, t, h)
	actor, brewfile := uuid.New(), uuid.New()
	preview, publication, workload, revision, grant, generation := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	statements := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, []any{actor}},
		{`INSERT INTO brewfiles(id,name,source,source_digest,authoritative,created_by_user_id,created_at,updated_at) VALUES($1,'Retained source',$2,sha256($2::bytea),false,$3,clock_timestamp(),clock_timestamp())`, []any{brewfile, []byte("brew \"git\"\n"), actor}},
		{`INSERT INTO audit_events(event_type,occurred_at) VALUES('foundation.started',clock_timestamp())`, nil},
		{`INSERT INTO mdm_cohort_previews(id,actor_user_id,session_id,request,source_digest,decisions,created_at,expires_at,source_snapshot) VALUES($1,$2,$3,'{}',sha256('chain-custody'::bytea),'{}',clock_timestamp(),clock_timestamp()+interval '1 hour',pg_current_snapshot())`, []any{preview, actor, uuid.New()}},
		{`INSERT INTO mdm_cohort_publications(id,preview_id,actor_user_id,session_id,published_at,credential_id) VALUES($1,$2,$3,$4,clock_timestamp(),$5)`, []any{publication, preview, actor, uuid.New(), uuid.New()}},
		{`INSERT INTO mdm_cohort_desired_revisions(id,publication_id,workload_id,kind,revision,body) VALUES($1,$2,$3,'declaration','retained-chain',jsonb_build_object('proposal',jsonb_build_object('id',($3::uuid)::text,'kind','declaration','revision','retained-chain')))`, []any{revision, publication, workload}},
		{`INSERT INTO mdm_cohort_desired_heads(workload_id,revision_id,publication_id) VALUES($1,$2,$3)`, []any{workload, revision, publication}},
		{`INSERT INTO mdm_cohort_outbox(id,revision_id,enrolment_id,authentication_generation,desired_present,state,updated_at,workload_id) VALUES($1,$2,$3,$4,true,'pending',clock_timestamp(),$5)`, []any{grant, revision, fixture.DeviceEnrolmentID, generation, workload}},
		{`INSERT INTO mdm_cohort_target_heads(workload_id,enrolment_id,effective_revision_id,authority_outbox_id,authentication_generation,desired_present) VALUES($1,$2,$3,$4,$5,true)`, []any{workload, fixture.DeviceEnrolmentID, revision, grant, generation}},
	}
	for _, statement := range statements {
		if _, err := h.ApplicationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	return fixture, actor, brewfile
}

const savedReceiptRetained = `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM brewfiles r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM audit_events r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM mdm_cohort_previews r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM mdm_cohort_publications r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM mdm_cohort_desired_revisions r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.workload_id) FROM mdm_cohort_desired_heads r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM mdm_cohort_outbox r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.workload_id,r.enrolment_id) FROM mdm_cohort_target_heads r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM mdm_cohort_source_movements r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.source_name) FROM mdm_cohort_source_registry r))::text`

func assertSavedReceiptLedger(ctx context.Context, t *testing.T, h *testdb.Harness, prior, target appschema.Source, id, oldLedger string) {
	t.Helper()
	query := `SELECT COALESCE(jsonb_agg(to_jsonb(m) ORDER BY id),'[]'::jsonb)::text FROM brewmdm_schema_migrations m WHERE id<$1`
	if chainText(ctx, t, h.MigrationPool(), query, id) != oldLedger {
		t.Fatal("migration altered prior ledger rows or timestamps")
	}
	var count int
	var digest string
	if err := h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM brewmdm_schema_migrations WHERE id=$1 AND from_digest=$2 AND to_digest=$3`, id, prior.HexDigest(), target.HexDigest()).Scan(&count); err != nil || count != 1 {
		t.Fatalf("%s ledger=%d err=%v", id, count, err)
	}
	if err := h.MigrationPool().QueryRow(ctx, `SELECT digest FROM brewmdm_schema_state WHERE singleton`).Scan(&digest); err != nil || digest != target.HexDigest() {
		t.Fatalf("%s digest=%s err=%v", id, digest, err)
	}
}

func expectChainRefusal(t *testing.T, err error, code string) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != code {
		t.Fatalf("want SQLSTATE %s; got %v", code, err)
	}
}

func TestSavedSourceMigration053FromExact052(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	const from = "8854f407b2a3b682fa6a27bffbca97b14a4b19d580288b28630cb5132664febb"
	prior, target, _ := savedReceiptStep(t, "053", "052", from)
	if bytes.Contains(prior.SQL, []byte("CREATE TABLE brewfile_source_revisions")) || bytes.Contains(prior.SQL, []byte("CREATE TABLE auth_flow_attempts")) || !bytes.Contains(prior.SQL, []byte("CREATE TABLE mdm_apps_books_units")) || !bytes.Contains(prior.SQL, []byte("CREATE TABLE mdm_cohort_target_heads")) {
		t.Fatal("053 predecessor is not the complete exact atomic052 shape")
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	fixture, actor, brewfile := seedSavedReceiptCustody(ctx, t, h)
	before := chainText(ctx, t, h.ApplicationPool(), savedReceiptRetained)
	ledger := chainText(ctx, t, h.MigrationPool(), `SELECT COALESCE(jsonb_agg(to_jsonb(m) ORDER BY id),'[]'::jsonb)::text FROM brewmdm_schema_migrations m`)
	identity := readInstanceIdentity(ctx, t, h)
	for range 2 {
		fpApply(ctx, t, h, target)
		fpAssertCustodyAndBindings(ctx, t, h, fixture)
		if readInstanceIdentity(ctx, t, h) != identity || chainText(ctx, t, h.ApplicationPool(), savedReceiptRetained) != before {
			t.Fatal("053 changed retained identity, author, audit, grants or movements")
		}
		if !bytes.Equal(fpCatalogFingerprint(ctx, t, h), fresh) {
			t.Fatal("053 migrated catalogue differs from fresh exact053")
		}
		assertSavedReceiptLedger(ctx, t, h, prior, target, "053", ledger)
	}
	if got := chainText(ctx, t, h.ApplicationPool(), `SELECT count(*)::text FROM brewfile_source_revisions`); got != "0" {
		t.Fatal("053 manufactured pre-cutover source history")
	}
	app := h.ApplicationPool()
	if _, err := app.Exec(ctx, `UPDATE brewfiles SET name='Revised source',source=$2,source_digest=sha256($2::bytea) WHERE id=$1`, brewfile, []byte("brew \"jq\"\n")); err != nil {
		t.Fatal(err)
	}
	if got := chainText(ctx, t, app, `SELECT jsonb_agg(jsonb_build_array(configuration_revision,name,convert_from(source,'UTF8'),observation_kind) ORDER BY configuration_revision)::text FROM brewfile_source_revisions WHERE brewfile_id=$1`, brewfile); got != `[[1, "Retained source", "brew \"git\"\n", "predecessor-at-edit"], [2, "Revised source", "brew \"jq\"\n", "authored-change"]]` {
		t.Fatalf("053 source history=%s", got)
	}
	for _, query := range []string{
		`UPDATE brewfile_source_revisions SET name='forged'`,
		`DELETE FROM brewfile_source_revisions`,
		`TRUNCATE brewfile_source_revisions`,
		`INSERT INTO brewfile_source_revisions SELECT * FROM brewfile_source_revisions`,
		`SELECT retain_brewfile_source_revision()`,
	} {
		_, err := app.Exec(ctx, query)
		expectChainRefusal(t, err, "42501")
	}
	for _, query := range []string{`UPDATE brewfile_source_revisions SET name='forged'`, `DELETE FROM brewfile_source_revisions`, `TRUNCATE brewfile_source_revisions`} {
		_, err := h.MigrationPool().Exec(ctx, query)
		expectChainRefusal(t, err, "P0001")
	}
	for _, pool := range []*pgxpool.Pool{h.DeliveryPool(), h.AssetPool()} {
		_, err := pool.Exec(ctx, `SELECT * FROM brewfile_source_revisions`)
		expectChainRefusal(t, err, "42501")
	}
	data := fmt.Sprintf(`{"sessionId":%q,"previousRevision":1,"configurationRevision":2,"sourceDigest":%q}`, uuid.New().String(), strings.Repeat("a", 64))
	if _, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('brewfile.source-revised',$1,$2,clock_timestamp(),$3::jsonb)`, actor, brewfile, data); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`{}`, strings.Replace(data, `"configurationRevision":2`, `"configurationRevision":3`, 1), strings.TrimSuffix(data, "}") + `,"source":"private"}`} {
		_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('brewfile.source-revised',$1,$2,clock_timestamp(),$3::jsonb)`, actor, brewfile, bad)
		expectChainRefusal(t, err, "23514")
	}
	_, err := app.Exec(ctx, `INSERT INTO audit_events(event_type,occurred_at,data) VALUES('foundation.started',clock_timestamp(),'{"source":"private"}')`)
	expectChainRefusal(t, err, "23514")
}
