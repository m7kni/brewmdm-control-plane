package cohort

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestFenceRefusesWriterAlreadyActiveAtPreviewAndNewUniverse(t *testing.T) {
	t.Parallel()
	service, h, owner, request, enrolment := publicationFixture(t)
	ctx := t.Context()
	writer, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(ctx) }()
	if _, err = writer.Exec(ctx, `UPDATE mdm_devices SET os_version='27.0.1' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment); err != nil {
		t.Fatal(err)
	}
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if err = writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Publish(ctx, owner, preview.ID, ""); err == nil {
		t.Fatal("pre-preview active writer escaped xid8 visibility fence")
	}
	preview, err = service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,platform,homebrew_prefix,enrollment_approving_owner_user_id,created_at)VALUES(gen_random_uuid(),'New cohort target','test','active','macos','/opt/homebrew',$1,clock_timestamp())`, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Publish(ctx, owner, preview.ID, ""); err == nil {
		t.Fatal("new universe target did not invalidate preview")
	}
	assertNoPublication(ctx, t, h.ApplicationPool())
}
func TestFinalFenceRefusesActiveUnrelatedSourceWriterAndDuplicateOwnMovement(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(ctx) }()
	if _, err = writer.Exec(ctx, `UPDATE device_fact_heads SET accepted_at=accepted_at`); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Publish(ctx, owner, preview.ID, ""); err == nil {
		t.Fatal("active source writer was accepted")
	}
	if err = writer.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	assertNoPublication(ctx, t, h.ApplicationPool())
	service.beforeFence = func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE mdm_cohort_desired_heads SET revision_id=revision_id`)
		return err
	}
	if _, err = service.Publish(ctx, owner, preview.ID, ""); err == nil {
		t.Fatal("extra own head movement escaped multiset comparison")
	}
	assertNoPublication(ctx, t, h.ApplicationPool())
}

// Session retention protection must precede RR snapshot establishment. Cleanup
// executes while preview waits at the session lock, then publication succeeds
// using the post-cleanup snapshot without relying on pruned movement evidence.
func TestPreviewRetentionHandshakePrecedesSnapshotWhileCleanupRuns(t *testing.T) {
	t.Parallel()
	service, h, owner, request, enrolment := publicationFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cleanup, err := h.MigrationPool().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup.Release()
	if _, err = cleanup.Exec(ctx, `SELECT pg_advisory_lock(hashtextextended($1,0))`, retentionKey); err != nil {
		t.Fatal(err)
	}
	released := false
	defer func() {
		if !released {
			_, _ = cleanup.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock(hashtextextended($1,0))`, retentionKey)
		}
	}()
	type result struct {
		preview Preview
		err     error
	}
	done := make(chan result, 1)
	go func() { preview, err := service.Preview(ctx, owner, request); done <- result{preview, err} }()
	// Observe the actual waiting backend rather than assuming goroutine order.
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err = h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event='advisory' AND query LIKE 'SELECT pg_advisory_lock_shared%')`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.0.1' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment); err != nil {
		t.Fatal(err)
	}
	var removed int64
	if err = cleanup.QueryRow(ctx, `SELECT prune_mdm_cohort_source_movements($1)`, signedBound(service.limits.CleanupItems)).Scan(&removed); err != nil || removed == 0 {
		t.Fatalf("cleanup removed=%d err=%v", removed, err)
	}
	if _, err = cleanup.Exec(ctx, `SELECT pg_advisory_unlock(hashtextextended($1,0))`, retentionKey); err != nil {
		t.Fatal(err)
	}
	released = true
	var outcome result
	select {
	case outcome = <-done:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if outcome.err != nil {
		t.Fatal(outcome.err)
	}
	if _, err = service.Publish(ctx, owner, outcome.preview.ID, ""); err != nil {
		t.Fatalf("post-cleanup snapshot publication=%v", err)
	}
}

func assertNoPublication(ctx context.Context, t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	var count int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_cohort_publications)+(SELECT count(*) FROM mdm_cohort_desired_revisions)+(SELECT count(*) FROM mdm_cohort_outbox)`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("failed publication effects=%d err=%v", count, err)
	}
}
