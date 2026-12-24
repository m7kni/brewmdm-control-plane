package maintenance

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func TestFleetLogExpiryIndexes(t *testing.T) {
	t.Parallel()
	h := startMaintenanceSchema(t)
	for _, key := range []struct{ table, columns string }{
		{"endpoint_log_stream_batches", "retention_class, received_at, id"},
		{"endpoint_log_stream_refused_receipts", "retention_class, received_at, id"},
		{"endpoint_log_stream_records", "batch_id"},
		{"endpoint_log_stream_loss_intervals", "batch_id"},
		{"endpoint_log_stream_audit_events", "batch_id"},
		{"endpoint_log_stream_audit_events", "occurred_at, id"},
	} {
		var ok bool
		err := h.ApplicationPool().QueryRow(t.Context(), `SELECT EXISTS(SELECT FROM pg_indexes WHERE schemaname='public' AND tablename=$1 AND strpos(indexdef,'USING btree ('||$2||')')>0)`, key.table, key.columns).Scan(&ok)
		if err != nil || !ok {
			t.Errorf("missing cleanup index on %s (%s): %v", key.table, key.columns, err)
		}
	}
}

func TestFleetCleanupAuditOnCompleteSchema(t *testing.T) {
	t.Parallel()
	h := startMaintenanceSchema(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	a := audit.NewRetentionMaintenanceAppender()
	for _, class := range []retention.Class{retention.EndpointLogDiagnostic, retention.EndpointLogAudit, retention.CommandAnalytics} {
		now := time.Now().UTC().Truncate(time.Microsecond)
		if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return a.AppendRetentionMaintenance(ctx, tx, retention.AuditRecord{Class: class, RunID: uuid.NewString(), CompletedAt: now, CutoffAt: now.Add(-24 * time.Hour), AffectedCount: 1})
		}); err != nil {
			t.Errorf("%s cleanup cannot commit its audit event: %v", class, err)
		}
	}
}

// Exercise the real appender and the class transaction together. A zero-row
// pass only writes a receipt and cannot reproduce an audit rollback.
type cleanupPolicy struct{}

func (cleanupPolicy) Window(class retention.Class) (time.Duration, bool) {
	switch class {
	case retention.EndpointLogAudit:
		return 365 * 24 * time.Hour, true
	case retention.EndpointLogDiagnostic:
		return 7 * 24 * time.Hour, true
	case retention.CommandAnalytics:
		return 24 * time.Hour, true
	}
	return 0, false
}
func (cleanupPolicy) BatchSize(retention.Class) (int, bool) { return 1000, true }

func TestFleetCleanupCommitsWithReceipt(t *testing.T) {
	t.Parallel()
	h := startMaintenanceSchema(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	device := uuid.New()
	for _, stmt := range []string{
		`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
 VALUES($1,'sample','test','active',gen_random_uuid(),now(),'macos','/opt/homebrew')`,
		`INSERT INTO command_analytics_windows SELECT $1,now()-interval '49 hours',now()-interval '48 hours',false,now()`,
		`INSERT INTO endpoint_log_stream_refused_receipts (id,instance_id,device_id,batch_id,first_sequence,last_sequence,batch_sha256,retention_class,received_at,receipt_id)
 SELECT gen_random_uuid(),instance_id,$1,gen_random_uuid(),1,1,sha256('x'),'diagnostic',now()-interval '8 days',gen_random_uuid() FROM brewmdm_instance_identity`,
		`INSERT INTO endpoint_log_stream_audit_events (id,instance_id,device_id,event,occurred_at)
 SELECT gen_random_uuid(),instance_id,$1,'batch-accepted',now()-interval '366 days' FROM brewmdm_instance_identity`,
	} {
		if _, err := pool.Exec(ctx, stmt, device); err != nil {
			t.Fatal(err)
		}
	}
	service := retention.NewService(pool, audit.NewRetentionMaintenanceAppender())
	for _, class := range []retention.Class{retention.EndpointLogDiagnostic, retention.EndpointLogAudit, retention.CommandAnalytics} {
		id := uuid.NewString()
		res, err := service.Run(ctx, retention.RunInput{Class: class, RunID: id, Policy: cleanupPolicy{}})
		if err != nil || res.AffectedCount() != 1 {
			t.Errorf("%s removed %d rows: %v", class, res.AffectedCount(), err)
			continue
		}
		var committed bool
		if err := pool.QueryRow(ctx, `SELECT count(*)=1 FROM audit_events a
 JOIN retention_maintenance_receipts r ON r.run_id::text=a.data->>'runId'
 WHERE a.event_type='retention.maintenance.completed' AND a.data->>'class'=$1 AND r.retention_class=$1 AND r.run_id::text=$2
 AND r.affected_count=1`, string(class), id).Scan(&committed); err != nil || !committed {
			t.Errorf("missing receipt and audit for %s: %v", class, err)
		}
	}
}

// Each audit deletion also checks the receipt foreign key. Indexing the
// delivery ID alone still makes that check visit every delivered event.
func TestFleetAuditReceiptCascadeReadsOnlyMatchingDeliveries(t *testing.T) {
	t.Parallel()
	h := startMaintenanceSchema(t)
	ctx := t.Context()
	tx, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
 WITH events AS (
    INSERT INTO audit_events(event_type,occurred_at)
    SELECT 'foundation.started',now()-interval '366 days' FROM generate_series(1,4096)
    RETURNING id,occurred_at
 ), messages AS (
    INSERT INTO outbox_events(topic,payload,created_at,available_at,delivered_at)
    SELECT 'audit.event-recorded',jsonb_build_object('auditEventId',id::text),occurred_at,occurred_at,occurred_at FROM events
    RETURNING id,payload,delivered_at
 )
 INSERT INTO outbox_delivery_receipts(delivery_id,topic,audit_event_id,notified_at)
 SELECT id,'audit.event-recorded',(payload->>'auditEventId')::uuid,delivered_at FROM messages;
 ANALYZE outbox_delivery_receipts`); err != nil {
		t.Fatal(err)
	}
	reads := func() int64 {
		t.Helper()
		var n int64
		if err := tx.QueryRow(ctx, `SELECT seq_tup_read + idx_tup_fetch FROM pg_stat_xact_user_tables
WHERE relname='outbox_delivery_receipts'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := reads()
	result, err := tx.Exec(ctx, `DELETE FROM audit_events WHERE id IN (
 SELECT id FROM audit_events WHERE event_type='foundation.started' AND occurred_at < now()-interval '365 days'
 ORDER BY occurred_at,id LIMIT 8)`)
	if err != nil || result.RowsAffected() != 8 {
		t.Fatalf("delete eight audit events: %v, %v", result, err)
	}
	if n := reads() - before; n > 64 {
		t.Errorf("receipt cascade visited %d tuples for eight events", n)
	}
	var kept int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM outbox_delivery_receipts WHERE notified_at=now()-interval '366 days'`).Scan(&kept); err != nil || kept != 4088 {
		t.Fatalf("remaining receipts = %d, %v", kept, err)
	}
}
