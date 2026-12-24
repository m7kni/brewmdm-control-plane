package schema_test

import (
	"bytes"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func seedWaitingSignIn(t *testing.T, h *testdb.Harness) {
	t.Helper()
	if _, err := h.MigrationPool().Exec(t.Context(), `
 INSERT INTO mdm_ade_sync_state(server_id,credential_version) VALUES('fixture','fixture');
 INSERT INTO mdm_ade_profiles(server_id,profile_uuid,platform,os_major,os_minor,definition)
 VALUES('fixture','profile','macos',15,0,'{}');
 INSERT INTO mdm_ade_sign_in_attempts(id,server_id,serial_number,claimed_udid,profile_uuid,machineinfo_sha256,
    machineinfo_cms,browser_binding_sha256,state,started_at,expires_at)
 VALUES(gen_random_uuid(),'fixture','waiting','device','profile',sha256('device'),'signed',sha256('original'),
    'started',now(),now()+interval '10 minutes')`); err != nil {
		t.Fatal(err)
	}
}

func TestADEWaitingAttemptHandover(t *testing.T) {
	h := startEmptyParallel(t)
	fingerprinttest.Apply(t.Context(), t, h, currentSchemaCached(t))
	seedWaitingSignIn(t, h)
	checkWaitingSignIn(t, h)
}

func checkWaitingSignIn(t *testing.T, h *testdb.Harness) {
	t.Helper()
	ctx, pool := t.Context(), h.ApplicationPool()
	// The previous server abandons all waiting attempts and opens a new
	// browser binding in the same transaction. Both browsers must survive.
	const start = `INSERT INTO mdm_ade_sign_in_attempts(id,server_id,serial_number,claimed_udid,profile_uuid,
 machineinfo_sha256,machineinfo_cms,browser_binding_sha256,state,started_at,expires_at)
 VALUES(gen_random_uuid(),'fixture','waiting','device','profile',sha256('device'),'signed',sha256('replacement'),
 'started',clock_timestamp(),clock_timestamp()+interval '10 minutes')`
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE mdm_ade_sign_in_attempts SET state='abandoned',abandoned_at=clock_timestamp(),
   machineinfo_cms=NULL,browser_binding_sha256=NULL WHERE server_id=$1 AND serial_number=$2 AND
   (state='started' OR (state='authenticated' AND expires_at<=clock_timestamp()))`, "fixture", "waiting"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, start)
		return err
	})
	if err != nil {
		t.Fatalf("legacy second start: %v", err)
	}
	var open int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_ade_sign_in_attempts WHERE state='started' AND serial_number='waiting'`).Scan(&open); err != nil || open != 2 {
		t.Fatalf("waiting browsers = %d, want both: %v", open, err)
	}
	// The old handler may still settle its own failed verification.
	tag, err := pool.Exec(ctx, `UPDATE mdm_ade_sign_in_attempts SET state='failed',failure_reason='verification-failed',failed_at=clock_timestamp(),
 machineinfo_cms=NULL,browser_binding_sha256=NULL WHERE server_id='fixture' AND serial_number='waiting'
 AND state='started' AND browser_binding_sha256=sha256('replacement')`)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("failed verification affected %d, %v", tag.RowsAffected(), err)
	}
	// A new server can also settle a genuine outage on just one attempt.
	tag, err = pool.Exec(ctx, `UPDATE mdm_ade_sign_in_attempts SET state='abandoned',abandoned_at=clock_timestamp(),
 closed_reason='interrupted',machineinfo_cms=NULL,browser_binding_sha256=NULL WHERE server_id='fixture' AND serial_number='waiting'
 AND state='started' AND browser_binding_sha256=sha256('original') AND machineinfo_cms='signed'`)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("settling original browser affected %d rows, %v", tag.RowsAffected(), err)
	}
	if _, err = pool.Exec(ctx, start); err != nil {
		t.Fatalf("fresh start after settlement: %v", err)
	}
}

// A waiting browser from before the handover keeps its evidence and the
// previous server can still settle a real failure and open the next attempt.
func TestADEWaitingAttemptMigration(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	before, index := auditSchemaAt(t, current, "316")
	target := auditSchemaAfter(t, current, index)
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, before)
	seedWaitingSignIn(t, h)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("upgraded ADE schema differs from fresh schema")
	}
	checkWaitingSignIn(t, h)
}
