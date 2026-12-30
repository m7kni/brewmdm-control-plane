package maintenance

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
)

func TestAuditExportLifecycle(t *testing.T) {
	t.Parallel()
	h := startMaintenanceSchema(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	owner := seedRetentionPolicyOwner(ctx, t, h).UserID
	if _, err := pool.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data)
		VALUES ('user.authenticated',$1,$1,statement_timestamp(),'{}')`, owner); err != nil {
		t.Fatal(err)
	}
	exports, err := auditexport.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	makeExport := func() auditexport.Artifact {
		t.Helper()
		artifact, err := exports.Export(ctx, owner, auditexport.Scope{EventTypes: []string{"user.authenticated"}}, auditexport.JSON)
		if err != nil || artifact.RowCount == 0 {
			t.Fatalf("create audit export: rows=%d, err=%v", artifact.RowCount, err)
		}
		return artifact
	}
	oldest, next, current := makeExport(), makeExport(), makeExport()
	// Move the two fixture downloads past their deadlines without waiting on
	// wall-clock time. The third keeps its original, verifiable evidence bytes.
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE audit_export_artifacts
		SET created_at=statement_timestamp()-interval '1 day',
		    expires_at=statement_timestamp()-CASE WHEN id=$1 THEN interval '2 hours' ELSE interval '1 hour' END
		WHERE id IN ($1,$2)`, oldest.ID, next.ID); err != nil {
		t.Fatal(err)
	}

	bulkReceipt := func(artifact auditexport.Artifact) string {
		t.Helper()
		var snapshot string
		if err := pool.QueryRow(ctx, `SELECT to_jsonb(receipt)::text FROM audit_export_bulk_reads AS receipt
			WHERE artifact_id=$1 AND actor_user_id=$2 AND row_count=$3 AND evidence_digest=decode($4,'hex')`,
			artifact.ID, owner, artifact.RowCount, artifact.EvidenceDigest).Scan(&snapshot); err != nil {
			t.Fatalf("read bulk export receipt: %v", err)
		}
		return snapshot
	}
	oldestReceipt, nextReceipt := bulkReceipt(oldest), bulkReceipt(next)
	history := func() map[string]auditexport.HistoryItem {
		t.Helper()
		items, err := exports.List(ctx)
		if err != nil || len(items) != 3 {
			t.Fatalf("export history: items=%d, err=%v", len(items), err)
		}
		byID := make(map[string]auditexport.HistoryItem, len(items))
		for _, item := range items {
			byID[item.ID] = item
		}
		return byID
	}
	before := history()
	if before[oldest.ID].State != auditexport.Expired || before[next.ID].State != auditexport.Expired || before[current.ID].State != auditexport.Available {
		t.Fatal("fixture export history does not show two expired entries and one available entry")
	}

	task := TransientRetentionTask{Service: retention.NewService(pool, audit.NewRetentionMaintenanceAppender()), Pool: pool}
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainTransient, Cadence: time.Hour, BatchSize: 1}}, []Task{task})
	if err != nil {
		t.Fatal(err)
	}
	run := func() {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE maintenance_domain_cursors SET next_due_at=clock_timestamp() WHERE domain='transient'`); err != nil {
			t.Fatal(err)
		}
		if ran, err := scheduler.RunOnce(ctx); !ran || err != nil {
			t.Fatalf("transient retention: ran=%t, err=%v", ran, err)
		}
	}
	contentCleared := func(artifact auditexport.Artifact) bool {
		t.Helper()
		var cleared bool
		if err := pool.QueryRow(ctx, `SELECT content IS NULL FROM audit_export_artifacts WHERE id=$1`, artifact.ID).Scan(&cleared); err != nil {
			t.Fatalf("read export content state: %v", err)
		}
		return cleared
	}
	run()
	if !contentCleared(oldest) {
		t.Fatal("retention did not clear the first expired export")
	}
	if contentCleared(next) {
		t.Fatal("a one-row batch changed a second export")
	}
	run()
	if !contentCleared(next) {
		t.Fatal("the next retention pass did not clear the second expired export")
	}
	if !reflect.DeepEqual(history(), before) || bulkReceipt(oldest) != oldestReceipt || bulkReceipt(next) != nextReceipt {
		t.Fatal("retention changed export history or bulk read receipts")
	}
	if _, err := exports.Open(ctx, owner, oldest.ID); !errors.Is(err, auditexport.ErrNotFound) {
		t.Fatalf("open expired export: %v, want not found", err)
	}
	opened, err := exports.Open(ctx, owner, current.ID)
	if err != nil || !bytes.Equal(opened.Content, current.Content) || opened.EvidenceDigest != current.EvidenceDigest {
		t.Fatalf("open current export did not return the original evidence: %v", err)
	}
}
