package pkgcatalogue_test

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

func TestSelfServiceFailureSweepFindsNewFulfilmentWithoutManualRegistration(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	pool := f.h.ApplicationPool()
	if _, err := pool.Exec(f.ctx, `WITH sink AS (INSERT INTO notification_sinks (id, kind, destination_source, created_by_user_id, created_at) VALUES (gen_random_uuid(), 'email', 'process-configuration', $1, now()) RETURNING id)
 INSERT INTO notification_subscriptions (id,sink_id,event_type,created_by_user_id,created_at)
 SELECT gen_random_uuid(),sink.id,event_type,$1,now() FROM sink CROSS JOIN unnest(ARRAY['catalogue.request-awaiting-approval','catalogue.delivery-failed']) AS event_type`, f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalRequired)
	request, _ := f.submit(t, token, offer, "audited-failure")
	request, err := f.service.ApproveSelfServiceRequest(f.ctx, f.owner, uuid.MustParse(request.ID))
	if err != nil || request.State != pkgcatalogue.RequestQueued || request.DeliveryID == nil {
		t.Fatalf("approved request = %+v: %v", request, err)
	}
	f.failInstall(t, e)
	f.sweepFailures(t, 1)
	f.sweepFailures(t, 0)
	f.assertFailureFact(t, request, pkgcatalogue.FailureInstallRefused, 1)
	for id, want := range map[string]string{request.ID: "catalogue.request-awaiting-approval", *request.DeliveryID: "catalogue.delivery-failed"} {
		var got string
		if err := pool.QueryRow(f.ctx, `SELECT event_type FROM notification_event_records WHERE id=$1`, id).Scan(&got); err != nil || got != want {
			t.Fatalf("notification = %q, want %q: %v", got, want, err)
		}
	}
}

func TestSelfServiceFailureSweepPersistsFIFOAndWrapsUnderNewArrivals(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	early, later, newArrival := f.mac(t, 8191), f.mac(t, 8191), f.mac(t, 8191)
	earlyToken, _ := f.agentMac(t, early)
	laterToken, _ := f.agentMac(t, later)
	newToken, _ := f.agentMac(t, newArrival)
	offer := f.offer(t, f.groupOf(t, early, later, newArrival), pkgcatalogue.ApprovalNotRequired)
	first, _ := f.submit(t, earlyToken, offer, "fifo-first")
	pageTail := f.failureWorkPosition(t, uuid.MustParse(first.ID))
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if limits.PageItems < 2 {
		t.Fatal("fixture requires a page that can hold two fulfilments")
	}
	// Fill the first page with open deliveries using the same queue time. The
	// oldest refused delivery must be seen before, but not hold up, the rest.
	for index := uint64(1); index < limits.PageItems; index++ {
		pageTail = cloneOpenSelfServiceFulfilment(t, f, first)
	}
	last, _ := f.submit(t, laterToken, offer, "fifo-last-before-fence")
	fence := f.failureWorkPosition(t, uuid.MustParse(last.ID))
	f.failInstall(t, early)
	f.failInstall(t, later)
	lock, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lock.Rollback(f.ctx) })
	var locked uuid.UUID
	if err := lock.QueryRow(f.ctx, `SELECT request_id FROM mdm_self_service_fulfilments WHERE request_id=$1 FOR UPDATE`, first.ID).Scan(&locked); err != nil {
		t.Fatal(err)
	}
	f.sweepFailuresFromNewPool(t, 0)
	f.assertFailureCheckpoint(t, pageTail, fence)
	if err := lock.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	fresh, _ := f.submit(t, newToken, offer, "fifo-new-after-fence")
	freshPosition := f.failureWorkPosition(t, uuid.MustParse(fresh.ID))
	f.failInstall(t, newArrival)
	if freshPosition <= fence {
		t.Fatal("fixture did not add work beyond the first pass")
	}

	// The previous worker's pool is closed. Only its committed database row
	// can resume the old pass; a new arrival cannot extend that pass.
	f.sweepFailuresFromNewPool(t, 1)
	f.assertFailureCheckpoint(t, 0, 0)
	f.assertFailureFact(t, first, pkgcatalogue.FailureInstallRefused, 0)
	f.assertFailureFact(t, last, pkgcatalogue.FailureInstallRefused, 1)
	f.assertFailureFact(t, fresh, pkgcatalogue.FailureInstallRefused, 0)
	f.sweepFailures(t, 1)
	f.assertFailureCheckpoint(t, pageTail, freshPosition)
	f.assertFailureFact(t, first, pkgcatalogue.FailureInstallRefused, 1)
	f.assertFailureFact(t, fresh, pkgcatalogue.FailureInstallRefused, 0)
	f.sweepFailures(t, 1)
	f.assertFailureCheckpoint(t, 0, 0)
	f.assertFailureFact(t, fresh, pkgcatalogue.FailureInstallRefused, 1)
}

func TestSelfServiceFailureSweepRollsBackOutcomeWhenOutboxRefuses(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)
	request, _ := f.submit(t, token, offer, "refused-outbox")
	f.failInstall(t, e)
	migration := f.h.MigrationPool()
	if _, err := migration.Exec(f.ctx, `ALTER TABLE outbox_events ADD CONSTRAINT test_refuse_audit_wakeup CHECK (topic <> 'audit.event-recorded') NOT VALID`); err != nil {
		t.Fatal(err)
	}
	var refusal *pgconn.PgError
	if got, err := pkgcatalogue.SweepSelfServiceFailures(f.ctx, f.h.ApplicationPool()); got != 0 || !errors.As(err, &refusal) || refusal.ConstraintName != "test_refuse_audit_wakeup" {
		t.Fatalf("refused outbox recorded %d failures, want 0 and the fixture refusal: %v", got, err)
	}
	if got := f.count(t, `SELECT count(*) FROM mdm_self_service_failure_outcomes WHERE request_id=$1`, request.ID); got != 0 {
		t.Fatal("outbox refusal did not leave the fulfilment open")
	}
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.self-service.failed'`, request.ID); got != 0 {
		t.Fatal("outbox refusal left a failure audit fact")
	}
	if _, err := migration.Exec(f.ctx, `ALTER TABLE outbox_events DROP CONSTRAINT test_refuse_audit_wakeup`); err != nil {
		t.Fatal(err)
	}
	f.sweepFailures(t, 1)
	f.sweepFailures(t, 0)
	f.assertFailureFact(t, request, pkgcatalogue.FailureInstallRefused, 1)
}

func TestSelfServiceFailureSweepRecordsObservationNotQueueTime(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	e := f.mac(t, 8191)
	token, _ := f.agentMac(t, e)
	offer := f.offer(t, f.groupOf(t, e), pkgcatalogue.ApprovalNotRequired)
	request, _ := f.submit(t, token, offer, "observed-after-queue-loss")
	var queuedAt time.Time
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT requested_at FROM mdm_enterprise_application_deliveries WHERE id=$1`, *request.DeliveryID).Scan(&queuedAt); err != nil {
		t.Fatal(err)
	}
	f.reenrol(t, e)
	fallback := f.requestState(t, request.ID)
	if reasonOf(fallback) != pkgcatalogue.FailureReenrolled || !fallback.StateAt.Equal(queuedAt) {
		t.Fatalf("fixture did not produce a failure with the legacy queue-time fallback: %+v", fallback)
	}
	clock := func() time.Time {
		t.Helper()
		var at time.Time
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	before := clock()
	f.sweepFailures(t, 1)
	after := clock()
	var observedAt time.Time
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT observed_at FROM mdm_self_service_failure_outcomes WHERE request_id=$1`, request.ID).Scan(&observedAt); err != nil {
		t.Fatal(err)
	}
	if !observedAt.After(queuedAt) || observedAt.Before(before) || observedAt.After(after) {
		t.Fatalf("failure observation at %s, want during sweep [%s, %s] and after queue time %s", observedAt, before, after, queuedAt)
	}
	f.assertFailureFact(t, request, pkgcatalogue.FailureReenrolled, 1)
	if got := f.requestState(t, request.ID); got.State != fallback.State || reasonOf(got) != reasonOf(fallback) || !got.StateAt.Equal(fallback.StateAt) {
		t.Fatalf("sweep changed the existing read projection: got %+v, want %+v", got, fallback)
	}
}

func (f deliveryFixture) failureWorkPosition(t *testing.T, request uuid.UUID) int64 {
	t.Helper()
	var position int64
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT position FROM mdm_self_service_failure_work WHERE request_id=$1`, request).Scan(&position); err != nil {
		t.Fatal(err)
	}
	return position
}

func (f deliveryFixture) assertFailureCheckpoint(t *testing.T, wantAfter, wantThrough int64) {
	t.Helper()
	var after, through int64
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT after_position, through_position FROM mdm_self_service_failure_scan WHERE singleton`).Scan(&after, &through); err != nil {
		t.Fatal(err)
	}
	if after != wantAfter || through != wantThrough {
		t.Fatalf("persisted checkpoint = (%d, %d), want (%d, %d)", after, through, wantAfter, wantThrough)
	}
}

func (f deliveryFixture) sweepFailuresFromNewPool(t *testing.T, want int) {
	t.Helper()
	pool, err := pgxpool.NewWithConfig(f.ctx, f.h.ApplicationPool().Config())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if got, err := pkgcatalogue.SweepSelfServiceFailures(f.ctx, pool); err != nil || got != want {
		t.Fatalf("fresh pool sweep recorded %d failures, want %d: %v", got, want, err)
	}
}

func (f deliveryFixture) sweepFailures(t *testing.T, want int) {
	t.Helper()
	if got, err := pkgcatalogue.SweepSelfServiceFailures(f.ctx, f.h.ApplicationPool()); err != nil || got != want {
		t.Fatalf("sweep recorded %d failures, want %d: %v", got, want, err)
	}
}

func (f deliveryFixture) assertFailureFact(t *testing.T, request pkgcatalogue.SelfServiceRequest, reason string, want int) {
	t.Helper()
	if got := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.self-service.failed' AND subject_id=$1`, request.ID); got != want {
		t.Fatalf("failure audit facts = %d, want %d", got, want)
	}
	if got := f.count(t, `SELECT count(*) FROM audit_events a JOIN mdm_self_service_failure_outcomes f ON a.subject_id=f.request_id
 JOIN outbox_events o ON o.topic='audit.event-recorded' AND o.payload=jsonb_build_object('auditEventId', a.id::text)
 WHERE a.event_type='mdm.self-service.failed' AND a.subject_id=$1
 AND a.actor_user_id IS NULL AND a.actor_device_id IS NULL
 AND a.data->>'itemId'=$2 AND a.data->>'revisionId'=$3 AND a.data->>'deviceId'=$4 AND a.data->>'deliveryId'=$5
 AND a.data->>'reason'=$6 AND f.reason=$6 AND (a.data->>'observedAt')::timestamptz=f.observed_at AND a.occurred_at=f.observed_at`,
		request.ID, request.ItemID, request.RevisionID, request.DeviceID, *request.DeliveryID, reason); got != want {
		t.Fatalf("matching outcome, audit and outbox sets = %d, want %d", got, want)
	}
}

func cloneOpenSelfServiceFulfilment(t *testing.T, f deliveryFixture, from pkgcatalogue.SelfServiceRequest) int64 {
	t.Helper()
	request, delivery := uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_enterprise_application_deliveries SELECT (jsonb_populate_record(d, jsonb_build_object('id', $1::uuid, 'command_uuid', $1::uuid::text,
 'manifest_url', 'https://console.example.test/mdm/v1/applications/' || replace($1::uuid::text, '-', '') || '/manifest',
 'verification_state', 'acknowledged', 'acknowledged_at', clock_timestamp(), 'verification_deadline', clock_timestamp() + interval '1 hour'))).*
 FROM mdm_enterprise_application_deliveries d WHERE d.id=$2`, []any{delivery, *from.DeliveryID}},
		{`INSERT INTO mdm_self_service_requests SELECT (jsonb_populate_record(r, jsonb_build_object('id', $1::uuid))).*
 FROM mdm_self_service_requests r WHERE r.id=$2`, []any{request, from.ID}},
		{`INSERT INTO mdm_self_service_fulfilments(request_id,delivery_id,authentication_generation,queued_at)
 SELECT $1,$2,authentication_generation,queued_at FROM mdm_self_service_fulfilments WHERE request_id=$3`, []any{request, delivery, from.ID}},
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO mdm_self_service_failure_work(request_id) VALUES ($1)`, request); err != nil {
		t.Fatal(err)
	}
	return f.failureWorkPosition(t, request)
}
