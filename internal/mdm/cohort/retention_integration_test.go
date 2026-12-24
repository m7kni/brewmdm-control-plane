package cohort

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Expired, unpublished transcripts are reclaimable, not immutable receipts.
func TestCohortRetentionReclaimsOnlyExpiredUnpublishedPreviews(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := service.Publish(ctx, owner, preview.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	clone := func(expired bool) string {
		t.Helper()
		id := uuid.NewString()
		_, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_cohort_previews(id,actor_user_id,session_id,request,source_digest,decisions,created_at,expires_at,source_snapshot)
 SELECT $2,actor_user_id,session_id,request,source_digest,decisions,clock_timestamp()-interval '2 hours',CASE WHEN $3 THEN clock_timestamp()-interval '1 hour' ELSE clock_timestamp()+interval '1 hour' END,source_snapshot FROM mdm_cohort_previews WHERE id=$1`, preview.ID, id, expired)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	expiredPublished := clone(true)
	if _, err = h.MigrationPool().Exec(ctx, `INSERT INTO mdm_cohort_publications(id,preview_id,actor_user_id,session_id,oidc_identity_id,published_at)
 SELECT gen_random_uuid(),$2,actor_user_id,session_id,oidc_identity_id,published_at FROM mdm_cohort_publications WHERE id=$1`, publication.ID, expiredPublished); err != nil {
		t.Fatal(err)
	}
	unexpired := clone(false)
	for range 3 {
		clone(true)
	}
	// The maintenance function remains atomic with its caller: aborted cleanup
	// must retain both transcripts and the movement evidence.
	var before, after string
	retainedSQL := `SELECT jsonb_build_array((SELECT jsonb_agg(to_jsonb(p) ORDER BY id) FROM mdm_cohort_previews p),(SELECT jsonb_agg(to_jsonb(m) ORDER BY id) FROM mdm_cohort_source_movements m))::text`
	if err = h.ApplicationPool().QueryRow(ctx, retainedSQL).Scan(&before); err != nil {
		t.Fatal(err)
	}
	cleanup, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cleanup.Rollback(ctx) }()
	var removed int64
	if err = cleanup.QueryRow(ctx, `SELECT prune_mdm_cohort_source_movements($1)`, signedBound(service.limits.CleanupItems)).Scan(&removed); err != nil || removed < 3 {
		t.Fatalf("transactional cleanup removed=%d err=%v", removed, err)
	}
	if err = cleanup.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err = h.ApplicationPool().QueryRow(ctx, retainedSQL).Scan(&after); err != nil || after != before {
		t.Fatalf("aborted cleanup changed retained evidence: %v", err)
	}
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT prune_mdm_cohort_source_movements(1)`).Scan(&removed); err != nil {
		t.Fatal(err)
	}
	var remaining int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_previews WHERE expires_at<clock_timestamp() AND id<>$1`, expiredPublished).Scan(&remaining); err != nil || remaining != 2 || removed != 1 {
		t.Fatalf("bounded expired-unpublished cleanup: remaining=%d removed=%d err=%v", remaining, removed, err)
	}
	if _, err = service.PruneMovements(ctx); err != nil {
		t.Fatal(err)
	}
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_previews`).Scan(&remaining); err != nil || remaining != 3 {
		t.Fatalf("retained previews=%d err=%v", remaining, err)
	}
	for _, query := range []string{
		`DELETE FROM mdm_cohort_previews WHERE id='` + unexpired + `'`,
		`DELETE FROM mdm_cohort_previews WHERE id='` + expiredPublished + `'`,
		`UPDATE mdm_cohort_previews SET expires_at=expires_at`,
		`TRUNCATE mdm_cohort_previews CASCADE`,
		`DELETE FROM mdm_cohort_publications`,
		`UPDATE mdm_cohort_publications SET published_at=published_at`,
	} {
		if _, err = h.MigrationPool().Exec(ctx, query); err == nil {
			t.Fatalf("immutable receipt operation accepted: %s", query)
		}
	}
	if _, err = h.ApplicationPool().Exec(ctx, `DELETE FROM mdm_cohort_previews`); err == nil {
		t.Fatal("application acquired direct preview DELETE authority")
	}
	if _, err = service.Publish(ctx, owner, publication.PreviewID, ""); err != nil {
		t.Fatalf("retained publication retry: %v", err)
	}
	if _, err = service.PreviewPage(ctx, owner, uuid.NewString(), ""); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing preview: %v", err)
	}
}

func TestCohortRetentionRefusesStaleSnapshotsAndHonorsPublicationHandshake(t *testing.T) {
	t.Parallel()
	service, h, owner, request, _ := publicationFixture(t)
	ctx := t.Context()
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(ctx) }()
	if _, err = holder.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))`, retentionKey); err != nil {
		t.Fatal(err)
	}
	var removed int64
	if removed, err = service.PruneMovements(ctx); err != nil || removed != 0 {
		t.Fatalf("cleanup crossed publication/preview retention lock: %d %v", removed, err)
	}
	if err = holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	stale, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stale.Rollback(ctx) }()
	if _, err = stale.Exec(ctx, `SELECT prune_mdm_cohort_source_movements(1)`); err == nil {
		t.Fatal("cleanup accepted repeatable-read snapshot")
	}
	if _, err = service.Publish(ctx, owner, preview.ID, ""); err != nil {
		t.Fatalf("publication after blocked cleanup: %v", err)
	}
}
