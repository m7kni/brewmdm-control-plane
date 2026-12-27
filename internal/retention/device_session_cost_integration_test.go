package retention

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/retentiondb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func seedSessionBacklog(t *testing.T, h *testdb.Harness, count int) {
	t.Helper()
	ctx := t.Context()
	db := h.MigrationPool()
	if _, err := db.Exec(ctx, fmt.Sprintf(`
 CREATE TEMP TABLE fleet AS SELECT gen_random_uuid() device,gen_random_uuid() key_id,gen_random_uuid() challenge,gen_random_uuid() id, now()-interval '10 days'+n*interval '1 second' ts FROM generate_series(1,%d) n;
 INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
 SELECT device,device::text,'test','active',gen_random_uuid(),ts,'macos','/opt/homebrew' FROM fleet;
 INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) SELECT key_id,device,1,sha256(uuid_send(device)),'active',ts FROM fleet;
 INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at)
 SELECT challenge,device,key_id,sha256(uuid_send(id)),sha256(uuid_send(id)),'device-session','expired',ts,ts+interval '1 minute',ts FROM fleet;
 INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
 SELECT id,device,key_id,challenge,sha256(uuid_send(id)),'expired',ts,ts,ts+interval '5 minutes',ts+interval '15 minutes' FROM fleet;
 INSERT INTO device_authority_receipts(idempotency_digest,operation,device_id,key_id,session_id,request_fingerprint,receipt,created_at)
 SELECT sha256(uuid_send(id)),'device-session',device,key_id,id,sha256(uuid_send(id)),'{}',ts FROM fleet;
 ANALYZE device_sessions;
 ANALYZE device_authority_receipts;`, count)); err != nil {
		t.Fatal(err)
	}
}

// Inspect reads in the deletion transaction itself. Timing includes unrelated
// jobs on the same runner and would not catch a small but linear scan.
func TestSessionReceiptCleanupReadsOnePage(t *testing.T) {
	t.Parallel()
	h := startTransientRetentionSchema(t)
	ctx := t.Context()
	seedSessionBacklog(t, h, 2048)
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	got, err := retentiondb.New(tx).DeleteExpiredDeviceSessionsWithOnlyDeviceSessionReceipts(ctx, retentiondb.DeleteExpiredDeviceSessionsWithOnlyDeviceSessionReceiptsParams{BatchSize: 8, CutoffAt: pgconv.Timestamptz(time.Now().Add(-7 * 24 * time.Hour).UTC())})
	if err != nil || got != 8 {
		t.Fatalf("deleted %d rows, want four pairs: %v", got, err)
	}
	var visited int
	if err := tx.QueryRow(ctx, `SELECT sum(seq_tup_read+idx_tup_fetch) FROM pg_stat_xact_user_tables
 WHERE relname IN ('device_sessions','device_authority_receipts')`).Scan(&visited); err != nil {
		t.Fatal(err)
	}
	if visited < 8 || visited > 128 {
		t.Fatalf("visited %d session and receipt tuples for four pairs", visited)
	}
}

type pageReads struct{ sessions int }

func (p *pageReads) AppendRetentionMaintenance(ctx context.Context, tx pgx.Tx, _ AuditRecord) error {
	return tx.QueryRow(ctx, `SELECT sum(seq_tup_read+idx_tup_fetch) FROM pg_stat_xact_user_tables
 WHERE relname IN ('device_sessions','device_authority_receipts')`).Scan(&p.sessions)
}

func TestTransientCatchUpDoesNotRepeatEmptyScans(t *testing.T) {
	t.Parallel()
	h := startTransientRetentionSchema(t)
	seedSessionBacklog(t, h, 16384)
	ctx := t.Context()
	reads := &pageReads{}
	service := NewService(h.ApplicationPool(), reads)
	sweep := func() {
		t.Helper()
		reads.sessions = 0
		result, err := service.Run(ctx, RunInput{RunID: uuid.NewString(), Class: TransientAuthDeviceState, Policy: testPolicy{window: 24 * time.Hour, batch: 64}})
		if err != nil || result.AffectedCount() < 64 || result.AffectedCount() > 65 {
			t.Fatalf("sweep = %v, %v", result, err)
		}
	}
	sweep()
	// A new backend isolates this page's counters from pending statistics
	// for the initial full sweep, even when both pages finish in a second.
	h.ApplicationPool().Reset()
	sweep()
	t.Logf("catch-up read %d session and receipt tuples", reads.sessions)
	if reads.sessions == 0 || reads.sessions > 1024 {
		t.Errorf("catch-up read %d session and receipt tuples for 64 changes", reads.sessions)
	}
	// Even under constant load, every relation must get another turn.
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO device_authority_admission(key_digest,key_kind,failures,window_started_at,expires_at) VALUES ('x','pre-resolution',1,now()-interval '4 days',now()-interval '3 days')`); err != nil {
		t.Fatal(err)
	}
	for range 16 {
		sweep()
	}
	var left bool
	if err := h.ApplicationPool().QueryRow(ctx, `select exists (select from device_authority_admission)`).Scan(&left); err != nil || left {
		t.Fatalf("newly expired row starved: left=%t, %v", left, err)
	}
}
