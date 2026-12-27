package schema_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Hold the first writer open after publication. Its transient key must
// exclude another publisher for that Mac, even for an unrelated package.
// A different Mac must still publish without waiting.
func TestPatchPublicationSerializesOnlyTheSameMac(t *testing.T) {
	h := startEmptyParallel(t)
	ctx := t.Context()
	fpApply(ctx, t, h, currentSchemaCached(t))
	app := h.ApplicationPool()
	// Negative control: suppress only the transient per-device key in this disposable database.
	mustExec(ctx, t, h.MigrationPool(), `CREATE FUNCTION omit_publisher_key() RETURNS trigger
 LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;
 CREATE TRIGGER omit_publisher_key BEFORE INSERT ON patch_resolution_evidence
 FOR EACH ROW WHEN (NEW.kind='publishing' AND NEW.transition_sequence=-1)
 EXECUTE FUNCTION omit_publisher_key()`)
	first, second, refresh := uuid.New(), uuid.New(), uuid.New()
	mustExec(ctx, t, app, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
 SELECT id,id::text,'test','active',gen_random_uuid(),now(),'macos','/opt/homebrew' FROM unnest($1::uuid[]) id`, []uuid.UUID{first, second})
	mustExec(ctx, t, app, `INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at)
 VALUES($1,'osv','available',now(),now(),now())`, refresh)
	publish := func(device uuid.UUID, token string) (pgx.Tx, error) {
		t.Helper()
		tx, err := app.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout='500ms'`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO advisory_finding_transitions(refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,installed_versions,occurred_at,severity,first_detection_known)
 VALUES($1,$2,'formula','',$3,'example','detected','["1"]',now(),'high',true)`, refresh, device, token); err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, `SET CONSTRAINTS patch_commit_evidence IMMEDIATE`)
		return tx, err
	}
	writer, err := publish(first, "one")
	if err != nil {
		t.Fatal(err)
	}
	other, err := publish(second, "two")
	if err != nil {
		t.Fatalf("unrelated Mac blocked: %v", err)
	}
	if err := other.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	blocked, err := publish(first, "three")
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatalf("same Mac published concurrently: %v", err)
	}
	if err := blocked.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	retry, err := publish(first, "three")
	if err != nil {
		t.Fatal(err)
	}
	if err := retry.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertPatchEvidence(t, h)
}

func assertPatchEvidence(t *testing.T, h *testdb.Harness) {
	t.Helper()
	var matches bool
	if err := h.MigrationPool().QueryRow(t.Context(), `SELECT NOT EXISTS (
 (TABLE patch_resolution_evidence EXCEPT ALL TABLE patch_expected_evidence)
 UNION ALL (TABLE patch_expected_evidence EXCEPT ALL TABLE patch_resolution_evidence))`).Scan(&matches); err != nil || !matches {
		t.Fatalf("published episodes differ from source or contain transaction markers: %v", err)
	}
}

func TestPatchHistoryDeletionWaitsForInventory(t *testing.T) {
	h := startEmptyParallel(t)
	ctx := t.Context()
	fpApply(ctx, t, h, currentSchemaCached(t))
	app := h.ApplicationPool()
	// Negative control: leave the projection triggers intact in this disposable database.
	mustExec(ctx, t, h.MigrationPool(), `ALTER TABLE device_homebrew_inventory_package_changes DISABLE TRIGGER patch_lock_history`)
	device := uuid.New()
	mustExec(ctx, t, app, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
 VALUES($1,'Mac','test','active',gen_random_uuid(),now(),'macos','/opt/homebrew')`, device)
	mustExec(ctx, t, app, `INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
 VALUES($1,sha256('patch'),'gzip',1,now())`, device)
	mustExec(ctx, t, app, `INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
 VALUES($1,$1,now(),now(),now(),now(),'test','test','first',sha256('patch'),true,'baseline')`, device)
	mustExec(ctx, t, app, `INSERT INTO device_homebrew_inventory_package_changes(device_id,after_observation_id,kind,tap_key,token,change_kind,after_facts)
 VALUES($1,$1,'formula','','one','added','{"currentVersion":"1"}')`, device)
	writer, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(ctx) }()
	if err := store.LockCatalogueAvailabilityReconciliation(ctx, writer); err != nil {
		t.Fatal(err)
	}
	remove := func() error {
		return store.WithTx(ctx, app, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout='500ms'`); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `DELETE FROM device_homebrew_inventory_package_changes WHERE device_id=$1`, device)
			return err
		})
	}
	var pgErr *pgconn.PgError
	if err := remove(); !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatalf("retention deleted history during inventory reconciliation: %v", err)
	}
	if err := writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := remove(); err != nil {
		t.Fatal(err)
	}
	var empty bool
	if err := app.QueryRow(ctx, `SELECT NOT EXISTS(TABLE patch_package_versions)`).Scan(&empty); err != nil || !empty {
		t.Fatalf("history-only version survived retention: %v", err)
	}
}
