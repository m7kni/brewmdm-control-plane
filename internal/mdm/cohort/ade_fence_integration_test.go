package cohort

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestADESourceFenceRegistryFKAndOwnWrites(t *testing.T) {
	t.Parallel()
	h := cohortDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = verifySourceRegistry(ctx, tx); err != nil {
		t.Fatal(err)
	}
	var body, snapshot string
	if err = tx.QueryRow(ctx, `SELECT prosrc,pg_current_snapshot()::text FROM pg_proc WHERE oid='lock_mdm_cohort_sources()'::regprocedure`).Scan(&body, &snapshot); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(regexp.MustCompile(`public\.[a-z_]+`).FindAllString(body, -1), sourceTables) {
		t.Fatal("SQL fence differs from fixed registry")
	}
	names := []string{"mdm_ade_assignment_completions", "mdm_ade_assignment_intents", "mdm_ade_bridge_admissions", "mdm_ade_bridge_assignment_receipts", "mdm_ade_bridge_authentications", "mdm_ade_bridge_events", "mdm_ade_bridge_observations", "mdm_ade_bridge_readbacks", "mdm_ade_bridge_renewals", "mdm_ade_enrolment_bridges", "mdm_ade_profile_provenance", "mdm_ade_sync_attempts", "mdm_ade_sync_receipts"}
	for _, n := range names {
		var registered, primary []string
		var movement, truncate bool
		err = tx.QueryRow(ctx, `SELECT r.key_columns,
   (SELECT array_agg(a.attname::text ORDER BY k.ordinality) FROM pg_index i CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY k(attnum,ordinality) JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.attnum WHERE i.indrelid=('public.'||$1)::regclass AND i.indisprimary),
   EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=('public.'||$1)::regclass AND tgname='mdm_cohort_source_movement' AND tgtype=29 AND tgenabled='O' AND tgfoid='record_mdm_cohort_source_movement()'::regprocedure),
   EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=('public.'||$1)::regclass AND tgname='mdm_cohort_source_no_truncate' AND tgtype=34 AND tgenabled='O' AND tgfoid='refuse_mdm_cohort_receipt_mutation()'::regprocedure)
   FROM mdm_cohort_source_registry r WHERE source_name=$1`, n).Scan(&registered, &primary, &movement, &truncate)
		if err != nil || !reflect.DeepEqual(registered, primary) || len(primary) == 0 || !movement || !truncate {
			t.Fatalf("incomplete ADE registry %s: %v", n, err)
		}
	}
	var uncovered bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint c JOIN pg_class child ON child.oid=c.conrelid JOIN pg_class parent ON parent.oid=c.confrelid WHERE c.contype='f' AND child.relname=ANY($1) AND NOT EXISTS(SELECT 1 FROM mdm_cohort_source_registry r WHERE r.source_name=parent.relname))`, names).Scan(&uncovered); err != nil || uncovered {
		t.Fatalf("ADE FK parent outside source fence: %v", err)
	}
	if err = finalFence(ctx, tx, snapshot, []HeadWitness{}); err != nil {
		t.Fatalf("unchanged source refused: %v", err)
	}
	// No cohort writer is authorized to add an ADE attempt, even if its ordinary
	// app-role SQL succeeds. The exact-own-write fence must observe that trigger.
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_sync_attempts(server_id,credential_version) VALUES('cohort-test','unknown')`); err != nil {
		t.Fatal(err)
	}
	if err = finalFence(ctx, tx, snapshot, []HeadWitness{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("unexpected own ADE write exempted: %v", err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// A writer after the captured snapshot must be visible to the real movement
	// fence, despite there being no positive ADE bridge/enrolment to read yet.
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_ade_sync_attempts(server_id,credential_version) VALUES('cohort-test','new-version')`); err != nil {
		t.Fatal(err)
	}
	tx, err = h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = finalFence(ctx, tx, snapshot, []HeadWitness{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("new negative-witness source movement exempted: %v", err)
	}
}

// The retired FileVault challenge table is history only (#1670). Its registry
// row must stay, nothing else may be missing or extra, the fence locks without
// the table, and a movement recorded for it still refuses an older preview.
func TestRetiredChallengeSourceStaysAsHistory(t *testing.T) {
	t.Parallel()
	h := cohortDB(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for _, change := range []struct{ name, sql string }{
		{"missing history entry", `DELETE FROM mdm_cohort_source_registry WHERE 'public.'||source_name=$1`},
		{"missing live entry", `DELETE FROM mdm_cohort_source_registry WHERE source_name='mdm_ade_sync_attempts' AND $1<>''`},
		{"unexpected entry", `INSERT INTO mdm_cohort_source_registry(source_name,key_columns) SELECT 'zz_unexpected',ARRAY[$1]`},
	} {
		tx, err := h.MigrationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, change.sql, historySource); err != nil {
			t.Fatalf("%s: %v", change.name, err)
		}
		if err = verifySourceRegistry(ctx, tx); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s = %v, want unavailable", change.name, err)
		}
		if err = tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var absent bool
	var snapshot string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT to_regclass($1) IS NULL,pg_current_snapshot()::text`, historySource).Scan(&absent, &snapshot); err != nil || !absent {
		t.Fatalf("retired source absent=%t err=%v", absent, err)
	}
	fence := func() error {
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		return finalFence(ctx, tx, snapshot, []HeadWitness{})
	}
	if err := fence(); err != nil {
		t.Fatalf("fence without the retired table = %v", err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_cohort_source_movements(source_name,operation) VALUES('mdm_filevault_reveal_challenge_bindings','INSERT')`); err != nil {
		t.Fatal(err)
	}
	if err := fence(); !errors.Is(err, ErrConflict) {
		t.Fatalf("fence after a retired source's movement = %v, want conflict", err)
	}
}
