package retention

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/retentiondb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// These are storage fixtures, not a signature verifier or evidence of an MDM
// installation. Only the schema owner can write a selection or paired pin.
type readerExec interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func readerWrite(t *testing.T, db readerExec, query string, args ...any) {
	t.Helper()
	tag, err := db.Exec(t.Context(), query, args...)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("reader fixture write: %v, %v", tag, err)
	}
}

func readerRefused(t *testing.T, db readerExec, code, query string, args ...any) {
	t.Helper()
	_, err := db.Exec(t.Context(), query, args...)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != code {
		t.Fatalf("expected SQLSTATE %s, got %v", code, err)
	}
}

func readerClaim(t *testing.T, h *testdb.Harness) uuid.UUID {
	t.Helper()
	// Public synthetic coordinates from protocol b9f96288
	// vectors/valid/device-enrollment-reader-pair-proposal-v1.json.
	id := uuid.MustParse("44556677-8899-4abb-8cdd-eeff00112233")
	readerWrite(t, h.ApplicationPool(), `INSERT INTO device_enrollment_claims
		(id,reserved_device_id,reserved_key_id,secret_digest,locator_digest,public_key,key_fingerprint,
		proposed_name,proposed_placement,endpoint_update_variant,device_identity_custody,status,
		key_possession_verified_at,created_at,expires_at)
		SELECT $1,'22334455-6677-8899-aabb-ccddeeff0011','33445566-7788-99aa-bbcc-ddeeff001122',sha256(uuid_send(gen_random_uuid())),
		sha256(uuid_send(gen_random_uuid())),material,sha256(material),'Synthetic Mac','Engineering',
		'test','system-keychain-root-helper/v1','approved',now(),now()-interval '1 minute',now()+interval '1 hour'
		FROM (SELECT decode('04','hex') || sha256(uuid_send(gen_random_uuid())) || sha256(uuid_send(gen_random_uuid())) AS material) f`, id)
	readerWrite(t, h.ApplicationPool(), `INSERT INTO device_enrollment_approvals
		(receipt_id,claim_id,owner_user_id,decision,decided_at,idempotency_digest,request_fingerprint)
		VALUES(gen_random_uuid(),$1,gen_random_uuid(),'approved',now(),sha256(uuid_send(gen_random_uuid())),sha256(uuid_send(gen_random_uuid())))`, id)
	return id
}

const readerStage = `UPDATE device_enrollment_claims c SET reader_stage = ROW(
	$2::uuid,i.instance_id,sha256(c.public_key),a.receipt_id,NULL,NULL,
	sha256(uuid_send(gen_random_uuid())),'55667788-99aa-4bcc-8dee-ff0011223344'::uuid,
	'66778899-aabb-4cdd-8eff-001122334455'::uuid,gen_random_uuid(),1,
	gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),NULL,
	sha256(uuid_send(gen_random_uuid())),gen_random_uuid(),sha256(uuid_send(gen_random_uuid())),
	gen_random_uuid(),gen_random_uuid(),sha256(uuid_send(gen_random_uuid())),
	gen_random_uuid(),gen_random_uuid(),sha256(uuid_send(gen_random_uuid())),
	gen_random_uuid(),gen_random_uuid(),sha256(uuid_send(gen_random_uuid())),0
)::device_reader_stage FROM brewmdm_instance_identity i,device_enrollment_approvals a
WHERE c.id=$1 AND a.claim_id=c.id AND c.status='approved'
AND (c.reader_stage).occurrence_id IS NOT DISTINCT FROM $3::uuid`

func readerState(t *testing.T, h *testdb.Harness, id uuid.UUID, status string, occurrence *uuid.UUID, spent int) {
	t.Helper()
	var ok bool
	err := h.MigrationPool().QueryRow(t.Context(), `SELECT status=$2
		AND (reader_stage).occurrence_id IS NOT DISTINCT FROM $3::uuid
		AND (reader_stage IS NOT DISTINCT FROM NULL) = ($3::uuid IS NULL)
		AND (SELECT count(*) FROM device_reader_occurrences)=$4
		FROM device_enrollment_claims WHERE id=$1`, id, status, occurrence, spent).Scan(&ok)
	if err != nil || !ok {
		t.Fatalf("wrong claim state or spent key count: %v", err)
	}
}

func TestReaderStageOrdinaryRefusalAfterWait(t *testing.T) {
	t.Parallel()
	h := startTransientRetentionSchema(t)
	ctx := t.Context()
	owner := h.MigrationPool()
	id, occurrence := readerClaim(t, h), uuid.New()
	readerWrite(t, owner, `UPDATE device_enrollment_claims SET expires_at=clock_timestamp()+interval '3 seconds' WHERE id=$1`, id)
	readerWrite(t, owner, readerStage, id, occurrence, nil)

	// Model the quota delay while holding the ordinary claim lock. Grouped
	// and interactive callers keep the earlier decision, unlike the portal.
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var stamp, deadline time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp(), expires_at FROM device_enrollment_claims
		WHERE id=$1 AND status='approved' FOR UPDATE`, id).Scan(&stamp, &deadline); err != nil {
		t.Fatal(err)
	}
	delay := deadline.Sub(stamp)
	if delay <= 0 || delay > 3*time.Second {
		t.Fatalf("expected live claim before wait, remaining %v", delay)
	}
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-time.After(delay + 10*time.Millisecond):
	}
	var elapsed bool
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp() > $1::timestamptz`, deadline).Scan(&elapsed); err != nil || !elapsed {
		t.Fatalf("claim deadline did not pass before refusal: %v", err)
	}
	// Same update as recordActiveNameCompletionRefusal, using the pre-wait stamp.
	readerWrite(t, tx, `UPDATE device_enrollment_claims
		SET completion_refusal_reason = 'active-name-conflict',
		    completion_refused_at = COALESCE(completion_refused_at, $2)
		WHERE id = $1 AND status = 'approved'`, id, stamp)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var recorded bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT completion_refusal_reason='active-name-conflict'
		AND completion_refused_at=$2 AND completion_refused_at < expires_at AND consumed_at IS NULL
		FROM device_enrollment_claims WHERE id=$1`, id, stamp).Scan(&recorded); err != nil || !recorded {
		t.Fatalf("ordinary refusal did not retain the earlier decision: %v", err)
	}
	readerState(t, h, id, "approved", &occurrence, 1)
}

func TestReaderStagePrivateInlineReplacementAndOrdinaryConsumption(t *testing.T) {
	t.Parallel()
	h := startTransientRetentionSchema(t)
	ctx := t.Context()
	owner, app := h.MigrationPool(), h.ApplicationPool()
	id, first, second := readerClaim(t, h), uuid.New(), uuid.New()
	var exposed bool
	if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM pg_roles r WHERE r.rolname IN ('brewmdm_app','brewmdm_delivery') AND (
		has_column_privilege(r.oid,'device_enrollment_claims','reader_stage','SELECT,INSERT,UPDATE') OR
		has_column_privilege(r.oid,'device_authentication_challenges','reader_occurrence_id','SELECT,INSERT,UPDATE') OR
		has_column_privilege(r.oid,'device_authentication_challenges','proposal_kind','SELECT,INSERT,UPDATE') OR
		has_table_privilege(r.oid,'device_reader_occurrences','SELECT,INSERT,UPDATE,DELETE,TRUNCATE') OR
		has_table_privilege(r.oid,'device_reader_associations','SELECT,INSERT,UPDATE,DELETE,TRUNCATE'))
	)`).Scan(&exposed); err != nil || exposed {
		t.Fatalf("reader grant exposure: %t, %v", exposed, err)
	}
	readerRefused(t, app, "42501", `SELECT * FROM device_enrollment_claims WHERE id=$1`, id)
	readerRefused(t, app, "42501", `UPDATE device_enrollment_claims SET reader_stage=NULL WHERE id=$1`, id)
	readerRefused(t, app, "42501", `SELECT * FROM device_reader_associations`)
	write, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = write.Rollback(ctx) }()
	readerWrite(t, write, readerStage, id, first, nil)
	var inline bool
	if err := write.QueryRow(ctx, `SELECT a.attstorage='p' AND pg_column_size(c.reader_stage)>0
		AND EXISTS (SELECT 1 FROM pg_stat_xact_all_tables s WHERE s.relid=p.reltoastrelid
		 AND s.n_tup_ins+s.n_tup_upd+s.n_tup_del=0)
		FROM pg_class p JOIN pg_attribute a ON a.attrelid=p.oid, device_enrollment_claims c
		WHERE p.oid='device_enrollment_claims'::regclass AND a.attname='reader_stage' AND c.id=$1`, id).Scan(&inline); err != nil || !inline {
		t.Fatalf("selection storage: %t, %v", inline, err)
	}
	if err := write.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// The application can record an ordinary refusal without reading or
	// re-reserving the stage. An approved staged claim is never consumed.
	readerWrite(t, app, `UPDATE device_enrollment_claims SET completion_refusal_reason='active-name-conflict',
		completion_refused_at=now() WHERE id=$1`, id)
	readerRefused(t, app, "23514", `UPDATE device_enrollment_claims SET consumed_at=now() WHERE id=$1`, id)
	readerState(t, h, id, "approved", &first, 1)
	readerRefused(t, owner, "23514", `UPDATE device_enrollment_claims SET reader_stage.asset_id=NULL WHERE id=$1`, id)
	readerRefused(t, owner, "23514", `UPDATE device_enrollment_claims SET reader_stage.approval_receipt_id=gen_random_uuid() WHERE id=$1`, id)
	readerRefused(t, owner, "23514", `UPDATE device_enrollment_claims SET public_key=sha256(public_key) WHERE id=$1`, id)
	readerRefused(t, owner, "23505", readerStage, id, first, first)
	tx, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	readerWrite(t, tx, readerStage, id, second, first)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	readerState(t, h, id, "approved", &first, 1)
	readerWrite(t, owner, readerStage, id, second, first)
	const withdraw = `UPDATE device_enrollment_claims SET reader_stage=NULL WHERE id=$1 AND (reader_stage).occurrence_id=$2`
	if tag, err := owner.Exec(ctx, withdraw, id, first); err != nil || tag.RowsAffected() != 0 {
		t.Fatalf("stale withdrawal: %v, %v", tag, err)
	}
	readerWrite(t, owner, withdraw, id, second)
	readerRefused(t, owner, "23505", readerStage, id, first, nil)
	readerState(t, h, id, "approved", nil, 2)
	readerWrite(t, owner, readerStage, id, uuid.New(), nil)
	readerWrite(t, app, `UPDATE device_enrollment_claims SET status='consumed',consumed_at=now() WHERE id=$1`, id)
	readerState(t, h, id, "consumed", nil, 3)
	var bindings int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM device_reader_associations`).Scan(&bindings); err != nil || bindings != 0 {
		t.Fatalf("ordinary consumption gained association: %d, %v", bindings, err)
	}
}

// Exercise the actual rotating transient loaders. Use a synthetic cutoff after
// claim expiry, not an early expiry update which would already clear staging.
func readerSweep(t *testing.T, h *testdb.Harness, updates, deletes int) pgx.Tx {
	t.Helper()
	ctx := t.Context()
	// Keep fixture writes and earlier sweeps off the backend whose counters
	// we measure. A non-zero starting count invalidates the observation.
	cfg := h.ApplicationPool().Config()
	cfg.MaxConns = 1
	cfg.MinConns = 0
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	assertReaderSweepWrites(t, tx, "before", 0, 0)
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()+interval '3 hours'`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	cutoff := pgconv.Timestamptz(now.Add(-time.Hour).UTC())
	n, err := deleteTransientState(ctx, tx, retentiondb.New(tx), cutoff, cutoff, now, 1, nil, &transientBacklog{})
	if err != nil || n != int64(updates+deletes) {
		t.Fatalf("one-slot sweep: %d, %v", n, err)
	}
	assertReaderSweepWrites(t, tx, "after", updates, deletes)
	return tx
}

func assertReaderSweepWrites(t *testing.T, tx pgx.Tx, phase string, updates, deletes int) {
	t.Helper()
	ctx := t.Context()
	var exact bool
	if err := tx.QueryRow(ctx, `SELECT
		(SELECT n_tup_upd=$1 AND n_tup_del=$2 AND n_tup_ins=0 FROM pg_stat_xact_all_tables
		 WHERE relid='device_enrollment_claims'::regclass)
		AND NOT EXISTS (SELECT 1 FROM pg_stat_xact_all_tables WHERE relid IN
		 ('device_reader_occurrences'::regclass,'device_reader_associations'::regclass,
		 (SELECT reltoastrelid FROM pg_class WHERE oid='device_enrollment_claims'::regclass))
		 AND n_tup_ins+n_tup_upd+n_tup_del<>0)`, updates, deletes).Scan(&exact); err != nil || !exact {
		t.Fatalf("unexpected extra retention writes %s sweep: %v", phase, err)
	}
}

func TestReaderStageOneSlotRetentionAndBothClaimLockOrders(t *testing.T) {
	t.Parallel()
	h := startTransientRetentionSchema(t)
	ctx := t.Context()
	owner := h.MigrationPool()
	id, occurrence := readerClaim(t, h), uuid.New()
	stage, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stage.Rollback(ctx) }()
	readerWrite(t, stage, readerStage, id, occurrence, nil)
	// Writer first: the referenced loader skips the locked parent.
	if err := readerSweep(t, h, 0, 0).Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := stage.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	readerState(t, h, id, "approved", &occurrence, 1)
	// Maintenance first: no competing writer may observe an available claim.
	sweep := readerSweep(t, h, 1, 0)
	readerRefused(t, owner, "55P03", `SELECT id FROM device_enrollment_claims WHERE id=$1 FOR UPDATE NOWAIT`, id)
	if err := sweep.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	readerState(t, h, id, "approved", &occurrence, 1)
	if err := readerSweep(t, h, 1, 0).Commit(ctx); err != nil {
		t.Fatal(err)
	}
	readerState(t, h, id, "expired", nil, 1)
	if tag, err := owner.Exec(ctx, readerStage, id, uuid.New(), nil); err != nil || tag.RowsAffected() != 0 {
		t.Fatalf("restaged expired claim: %v, %v", tag, err)
	}
	// An approved staged claim necessarily has an approval or use reference.
	// Exercise the delete loader on its real unreferenced pending shape.
	pending := uuid.New()
	readerWrite(t, h.ApplicationPool(), `INSERT INTO device_enrollment_claims
		(id,reserved_device_id,reserved_key_id,secret_digest,locator_digest,public_key,key_fingerprint,
		proposed_name,endpoint_update_variant,device_identity_custody,status,created_at,expires_at)
		VALUES ($1,gen_random_uuid(),gen_random_uuid(),'a','b','c','d','Pending Mac','test',
		'system-keychain-root-helper/v1','pending',now()-interval '2 hours',now()-interval '1 hour')`, pending)
	if err := readerSweep(t, h, 0, 1).Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var present bool
	if err := owner.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM device_enrollment_claims WHERE id=$1)`, pending).Scan(&present); err != nil || present {
		t.Fatalf("pending claim not removed: %v", err)
	}
	readerState(t, h, id, "expired", nil, 1)
}
