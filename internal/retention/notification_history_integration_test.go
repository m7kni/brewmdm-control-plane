package retention

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/retentiondb"
)

const notificationHistoryWindow = 24 * time.Hour

const (
	checkNotificationIntent     = `SELECT EXISTS(SELECT 1 FROM outbox_events WHERE id=$1)`
	checkNotificationRecord     = `SELECT EXISTS(SELECT 1 FROM notification_event_records WHERE id=$1)`
	checkNotificationDelivery   = `SELECT EXISTS(SELECT 1 FROM notification_deliveries WHERE event_record_id=$1)`
	checkNotificationRateDrop   = `SELECT EXISTS(SELECT 1 FROM notification_delivery_rate_drops WHERE event_record_id=$1)`
	checkNotificationRateWindow = `SELECT EXISTS(SELECT 1 FROM notification_delivery_rate_windows WHERE window_started_at=$1)`
	checkNotificationPaused     = `SELECT EXISTS(SELECT 1 FROM notification_paused_drops WHERE event_record_id=$1)`
)

type notificationHistory struct {
	t                  *testing.T
	ctx                context.Context
	app                *pgxpool.Pool
	service            *Service
	appender           *recordingAppender
	sink, subscription uuid.UUID
	now                time.Time
}

func startNotificationHistory(t *testing.T) *notificationHistory {
	t.Helper()
	h := &notificationHistory{t: t, ctx: t.Context(), app: startTransientRetentionSchema(t).ApplicationPool(), appender: &recordingAppender{}, sink: uuid.New(), subscription: uuid.New()}
	if err := h.app.QueryRow(h.ctx, `SELECT statement_timestamp()`).Scan(&h.now); err != nil {
		t.Fatal(err)
	}
	h.service = NewService(h.app, h.appender)
	owner := uuid.New()
	h.exec(`WITH person AS (
		INSERT INTO users(id,state,created_at) VALUES($1,'active',$2) RETURNING id
	) INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner, h.now)
	h.exec(`INSERT INTO notification_sinks(id,kind,destination_source,created_by_user_id,created_at) VALUES($1,'email','process-configuration',$2,$3)`, h.sink, owner, h.now)
	h.exec(`INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,'group.member-joined',$3,$4)`, h.subscription, h.sink, owner, h.now)
	h.exec(`INSERT INTO notification_audit_events(action,actor_user_id,subscription_id,occurred_at) VALUES('subscription-created',$1,$2,$3)`, owner, h.subscription, h.now)
	return h
}

func (h *notificationHistory) exec(sql string, args ...any) {
	h.t.Helper()
	if _, err := h.app.Exec(h.ctx, sql, args...); err != nil {
		h.t.Fatal(err)
	}
}

func (h *notificationHistory) expectRow(want bool, sql string, id any) {
	h.t.Helper()
	var got bool
	if err := h.app.QueryRow(h.ctx, sql, id).Scan(&got); err != nil || got != want {
		h.t.Fatalf("%s for %v = %t, %v; want %t", sql, id, got, err, want)
	}
}

func (h *notificationHistory) record(at time.Time) uuid.UUID {
	h.t.Helper()
	id := uuid.New()
	h.exec(`INSERT INTO notification_event_records(id,event_type,occurred_at) VALUES($1,'group.member-joined',$2)`, id, at)
	return id
}

func (h *notificationHistory) intent(topic, payload string, created time.Time, delivered, dead *time.Time) uuid.UUID {
	h.t.Helper()
	id := uuid.New()
	h.exec(`INSERT INTO outbox_events(id,topic,payload,created_at,available_at,delivered_at,dead_lettered_at) VALUES($1,$2,$3::jsonb,$4,$4,$5,$6)`, id, topic, payload, created, delivered, dead)
	return id
}

func (h *notificationHistory) fanOut(record uuid.UUID, at time.Time, delivered *time.Time) uuid.UUID {
	h.t.Helper()
	return h.intent("notification.fan-out-requested", `{"eventRecordId":"`+record.String()+`"}`, at, delivered, nil)
}

func (h *notificationHistory) direct(record uuid.UUID, created time.Time, delivered, dead *time.Time) uuid.UUID {
	h.t.Helper()
	return h.intent("notification.delivery-requested", `{"subscriptionId":"`+h.subscription.String()+`","eventRecordId":"`+record.String()+`"}`, created, delivered, dead)
}

func (h *notificationHistory) delivery(record uuid.UUID, created time.Time, delivered, dead *time.Time) uuid.UUID {
	h.t.Helper()
	intent := h.direct(record, created, delivered, dead)
	h.exec(`INSERT INTO notification_deliveries(id,subscription_id,event_record_id,outbox_event_id,created_at,delivered_at,failed_at) VALUES($1,$2,$3,$4,$5,$6,$7)`, uuid.New(), h.subscription, record, intent, created, delivered, dead)
	return intent
}

func (h *notificationHistory) run(batch int) Result {
	h.t.Helper()
	result, err := h.service.Run(h.ctx, RunInput{RunID: uuid.NewString(), Class: AuditEvents, Policy: testPolicy{window: notificationHistoryWindow, batch: batch}})
	if err != nil {
		h.t.Fatal(err)
	}
	return result
}

func (h *notificationHistory) expectSourceConfiguration() {
	h.t.Helper()
	h.expectRow(true, `SELECT EXISTS(SELECT 1 FROM notification_sinks WHERE id=$1)`, h.sink)
	h.expectRow(true, `SELECT EXISTS(SELECT 1 FROM notification_subscriptions WHERE id=$1)`, h.subscription)
	h.expectRow(true, `SELECT EXISTS(SELECT 1 FROM notification_audit_events WHERE subscription_id=$1 AND action='subscription-created')`, h.subscription)
}

func TestAuditRetentionDrainsNotificationHistoryInBatches(t *testing.T) {
	t.Parallel()
	h := startNotificationHistory(t)
	old, recent := h.now.Add(-2*notificationHistoryWindow), h.now
	expired, fresh, late := h.record(old), h.record(recent), h.record(old)
	oldDelivery := h.delivery(expired, old, nil, &old)
	oldFanOut := h.fanOut(expired, old, &old)
	freshDelivery := h.delivery(fresh, recent, &recent, nil)
	lateFanOut := h.fanOut(late, old, &recent)
	// Deliveries whose bookkeeping predates the outbox link still need an
	// explicit terminal timestamp. An old timestamp alone is not a status.
	legacyFinished, legacyPending := h.record(old), h.record(old)
	h.exec(`INSERT INTO notification_deliveries(id,subscription_id,event_record_id,created_at,delivered_at) VALUES($1,$3,$4,$6,$6),($2,$3,$5,$6,NULL)`, uuid.New(), uuid.New(), h.subscription, legacyFinished, legacyPending, old)
	for pass := range 6 {
		if got := h.run(1).AffectedCount(); got != 1 {
			t.Fatalf("pass %d affected %d rows with a one-row batch", pass, got)
		}
	}
	if got := h.run(1).AffectedCount(); got != 0 {
		t.Fatalf("retention after draining affected %d rows", got)
	}
	if len(h.appender.records) != 6 {
		t.Fatalf("wanted one audit receipt per nonempty run, got %d", len(h.appender.records))
	}
	for _, a := range h.appender.records {
		if a.Class != AuditEvents || a.AffectedCount != 1 {
			t.Fatalf("unexpected retention audit: %#v", a)
		}
	}
	for _, id := range []uuid.UUID{expired, legacyFinished} {
		h.expectRow(false, checkNotificationRecord, id)
		h.expectRow(false, checkNotificationDelivery, id)
	}
	for _, id := range []uuid.UUID{oldDelivery, oldFanOut} {
		h.expectRow(false, checkNotificationIntent, id)
	}
	for _, id := range []uuid.UUID{fresh, late, legacyPending} {
		h.expectRow(true, checkNotificationRecord, id)
	}
	for _, id := range []uuid.UUID{fresh, legacyPending} {
		h.expectRow(true, checkNotificationDelivery, id)
	}
	for _, id := range []uuid.UUID{freshDelivery, lateFanOut} {
		h.expectRow(true, checkNotificationIntent, id)
	}
	h.expectSourceConfiguration()
}

func TestAuditRetentionKeepsPendingReplayAndPausedSinkReceipts(t *testing.T) {
	t.Parallel()
	h := startNotificationHistory(t)
	old, auditAt := h.now.Add(-2*notificationHistoryWindow), h.now.AddDate(-2, 0, 0)
	pending, replayedFanOut, replayedAudit := h.record(old), h.record(old), h.record(auditAt)
	pendingDelivery := h.delivery(pending, old, nil, nil)
	fanOut := h.fanOut(replayedFanOut, old, nil)
	finished := h.delivery(replayedFanOut, old, &old, nil)
	auditIntent := h.intent("audit.event-recorded", `{"auditEventId":"`+replayedAudit.String()+`"}`, auditAt, nil, nil)
	// The audit source and the notification event record share identity.
	h.exec(`INSERT INTO audit_events(id,event_type,occurred_at) VALUES($1,'foundation.started',$2)`, replayedAudit, auditAt)
	const checkSourceAudit = `SELECT EXISTS(SELECT 1 FROM audit_events WHERE id=$1 AND event_type='foundation.started')`
	window := old.Truncate(time.Minute)
	h.exec(`INSERT INTO notification_delivery_rate_windows(window_started_at,delivered_count) VALUES($1,1)`, window)
	h.exec(`INSERT INTO notification_delivery_rate_drops(window_started_at,subscription_id,event_record_id,dropped_at) VALUES($1,$2,$3,$4)`, window, h.subscription, replayedAudit, old)
	paused, beforePause, orphan := h.record(old), h.record(old), h.record(old)
	orphanIntent := h.direct(orphan, old, nil, nil)
	h.exec(`UPDATE notification_sinks SET paused_at=$1,failure_run_started_at=$1,consecutive_failures=1 WHERE id=$2`, old, h.sink)
	h.exec(`INSERT INTO notification_paused_drops(sink_id,event_record_id,dropped_at) VALUES($1,$2,$4),($1,$3,$5)`, h.sink, paused, beforePause, old, old.Add(-time.Microsecond))

	if got := h.run(100).AffectedCount(); got != 2 {
		t.Fatalf("run affected %d rows; only the receipt before the pause and its record should expire", got)
	}
	for _, id := range []uuid.UUID{pending, replayedFanOut, replayedAudit, paused, orphan} {
		h.expectRow(true, checkNotificationRecord, id)
	}
	for _, id := range []uuid.UUID{pendingDelivery, fanOut, finished, auditIntent, orphanIntent} {
		h.expectRow(true, checkNotificationIntent, id)
	}
	h.expectRow(true, checkNotificationDelivery, replayedFanOut)
	h.expectRow(true, checkSourceAudit, replayedAudit)
	h.expectRow(true, checkNotificationRateDrop, replayedAudit)
	h.expectRow(true, checkNotificationRateWindow, window)
	h.expectRow(true, checkNotificationPaused, paused)
	h.expectRow(false, checkNotificationPaused, beforePause)
	h.expectRow(false, checkNotificationRecord, beforePause)

	h.exec(`UPDATE outbox_events SET delivered_at=$1 WHERE id=ANY($2::uuid[])`, old, []uuid.UUID{auditIntent, fanOut})
	h.exec(`UPDATE notification_sinks SET paused_at=NULL,consecutive_failures=0,failure_run_started_at=NULL WHERE id=$1`, h.sink)
	h.run(100)
	for _, id := range []uuid.UUID{replayedFanOut, replayedAudit, paused} {
		h.expectRow(false, checkNotificationRecord, id)
	}
	h.expectRow(false, checkSourceAudit, replayedAudit)
	h.expectRow(false, checkNotificationIntent, auditIntent)
	h.expectRow(false, checkNotificationRateDrop, replayedAudit)
	h.expectRow(false, checkNotificationRateWindow, window)
	h.expectRow(false, checkNotificationPaused, paused)
	h.expectRow(true, checkNotificationIntent, pendingDelivery)
	h.expectRow(true, checkNotificationRecord, orphan)
	h.expectSourceConfiguration()
}

func TestNotificationRetentionKeepsTheExactCutoff(t *testing.T) {
	t.Parallel()
	h := startNotificationHistory(t)
	// One database clock reading supplies both the cutoff and each fixture
	// timestamp. No wall-clock run may advance the boundary under this test.
	cutoff := h.now.Add(-notificationHistoryWindow)
	old, equal := cutoff.Add(-time.Microsecond), cutoff
	expired, boundary := h.record(old), h.record(equal)
	oldDelivery := h.delivery(expired, old, nil, &old)
	boundaryDelivery := h.delivery(boundary, old, &equal, nil)
	if err := store.WithTx(h.ctx, h.app, pgx.TxOptions{}, func(tx pgx.Tx) error {
		count, err := deleteNotificationHistory(h.ctx, retentiondb.New(tx), pgconv.Timestamptz(cutoff.UTC()), 100)
		if err != nil {
			return err
		}
		if count != 3 {
			t.Errorf("exact cutoff affected %d rows, want 3 strictly older rows", count)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	h.expectRow(false, checkNotificationIntent, oldDelivery)
	h.expectRow(false, checkNotificationRecord, expired)
	h.expectRow(true, checkNotificationIntent, boundaryDelivery)
	h.expectRow(true, checkNotificationDelivery, boundary)
	h.expectRow(true, checkNotificationRecord, boundary)
}
