package notification

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// WebhookSchemaVersion is the version of the signed webhook payload. Version 1
// carried only the event type and record identity; version 2 adds the time, the
// subject and a console link. Version 1 is retired.
const WebhookSchemaVersion = 2

// Subject kinds an event can be about.
const (
	SubjectDevice    = "device"
	SubjectEnrolment = "enrolment"
	SubjectOperation = "operation"
	SubjectGroup     = "group"
)

// Ref names one thing an event is about by kind and opaque identity.
type Ref struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

func (ref *Ref) valid() bool {
	if ref == nil {
		return true
	}
	if _, err := canonicalid.Read(ref.ID); err != nil {
		return false
	}
	switch ref.Kind {
	case SubjectDevice, SubjectEnrolment, SubjectOperation, SubjectGroup:
		return true
	}
	return false
}

// EventRecordView is what a receiver can read about one published event. It
// never carries a secret value.
type EventRecordView struct {
	ID         string    `json:"id"`
	EventType  EventType `json:"eventType"`
	OccurredAt time.Time `json:"occurredAt"`
	Subject    *Ref      `json:"subject"`
	Related    *Ref      `json:"related"`
	ConsoleURL string    `json:"consoleUrl"`
}

// PublishSubject fans one event out like Publish and records what it is about.
func (s *Service) PublishSubject(ctx context.Context, eventType EventType, eventRecordID string, subject, related *Ref) error {
	return s.PublishSubjectAt(ctx, eventType, eventRecordID, subject, related, time.Time{})
}

// PublishSubjectAt is PublishSubject for a source that has its own time, such
// as an audit event: the record keeps when it happened, not when it was
// published. A zero time means the database time of publication.
func (s *Service) PublishSubjectAt(ctx context.Context, eventType EventType, eventRecordID string, subject, related *Ref, occurredAt time.Time) error {
	record, err := canonicalid.Read(eventRecordID)
	if err != nil || !KnownEvent(eventType) || !subject.valid() || !related.valid() {
		return ErrInvalid
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return s.publishSubjectInTx(ctx, tx, eventType, record.String(), subject, related, occurredAt)
	})
}

// PublishSubjectInTx is PublishInTx for a producer that knows what the event
// is about. The record is written once, in the caller's transaction.
func (s *Service) PublishSubjectInTx(ctx context.Context, tx pgx.Tx, eventType EventType, eventRecordID string, subject, related *Ref) error {
	return s.publishSubjectInTx(ctx, tx, eventType, eventRecordID, subject, related, time.Time{})
}

func (s *Service) publishSubjectInTx(ctx context.Context, tx pgx.Tx, eventType EventType, eventRecordID string, subject, related *Ref, occurredAt time.Time) error {
	if s == nil || tx == nil {
		return ErrUnavailable
	}
	record, recorded, err := recordSubject(ctx, tx, eventType, eventRecordID, subject, related, occurredAt)
	if err != nil || !recorded {
		return err
	}
	return s.PublishInTx(ctx, tx, eventType, record.String())
}

// RecordSubjectInTx records one event and what it is about in the caller's
// transaction and leaves the rest to the outbox consumer, which locks the
// subscriptions, admits the event and fans it out (Dispatcher.fanOut). Use it
// instead of PublishSubjectInTx where the transaction does other work: it takes
// no lock that a producer of another event waits for. The caller records each
// source change once; a repeated record is fanned out again and coalesces.
func RecordSubjectInTx(ctx context.Context, tx pgx.Tx, eventType EventType, eventRecordID string, subject, related *Ref) error {
	if tx == nil {
		return ErrUnavailable
	}
	record, recorded, err := recordSubject(ctx, tx, eventType, eventRecordID, subject, related, time.Time{})
	if err != nil || !recorded {
		return err
	}
	event, err := outbox.NotificationFanOutRequested(record.String())
	if err != nil {
		return err
	}
	return outbox.NewPostgresStore().Enqueue(ctx, tx, prioritise(eventType, event))
}

// recordSubject writes the event record once. It reports false, and writes
// nothing, for an event nobody subscribes to.
func recordSubject(ctx context.Context, tx pgx.Tx, eventType EventType, eventRecordID string, subject, related *Ref, occurredAt time.Time) (uuid.UUID, bool, error) {
	record, err := canonicalid.Read(eventRecordID)
	if err != nil || !KnownEvent(eventType) || !subject.valid() || !related.valid() {
		return uuid.Nil, false, ErrInvalid
	}
	if subscribed, err := Subscribed(ctx, tx, eventType); err != nil || !subscribed {
		return uuid.Nil, false, err
	}
	now := occurredAt
	if now.IsZero() {
		var err error
		if now, err = store.DatabaseNow(ctx, tx); err != nil {
			return uuid.Nil, false, err
		}
	}
	var subjectKind, subjectID, relatedKind, relatedID *string
	if subject != nil {
		subjectKind, subjectID = &subject.Kind, &subject.ID
	}
	if related != nil {
		relatedKind, relatedID = &related.Kind, &related.ID
	}
	if _, err := tx.Exec(ctx, `INSERT INTO notification_event_records(id,event_type,occurred_at,subject_kind,subject_id,related_kind,related_id)
		VALUES($1,$2,$3,$4,$5::uuid,$6,$7::uuid) ON CONFLICT (id) DO NOTHING`, record, string(eventType), now, subjectKind, subjectID, relatedKind, relatedID); err != nil {
		return uuid.Nil, false, err
	}
	return record, true, nil
}

// Subscribed reports whether any sink subscribes to one of the events.
func Subscribed(ctx context.Context, tx pgx.Tx, events ...EventType) (bool, error) {
	names := make([]string, len(events))
	for index, event := range events {
		names[index] = string(event)
	}
	var subscribed bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM notification_subscriptions WHERE event_type=ANY($1::text[]))`, names).Scan(&subscribed)
	return subscribed, err
}

// PublishSubjectInTx publishes through a caller-owned transaction without a
// Service value, for producers that hold no notification dependency.
func PublishSubjectInTx(ctx context.Context, tx pgx.Tx, eventType EventType, eventRecordID string, subject, related *Ref) error {
	return (&Service{}).PublishSubjectInTx(ctx, tx, eventType, eventRecordID, subject, related)
}

// EventRecord returns one published event record. The caller needs the
// notifications capability, like every other notification read.
func (s *Service) EventRecord(ctx context.Context, session auth.Session, recordID string, publicOrigin string) (EventRecordView, error) {
	id, err := canonicalid.Read(recordID)
	if err != nil {
		return EventRecordView{}, ErrInvalid
	}
	var view EventRecordView
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := s.authorize(ctx, tx, session, false); err != nil {
			return err
		}
		record, err := loadEventRecord(ctx, tx, id)
		if err != nil {
			return err
		}
		record.ConsoleURL = recordConsoleLink(publicOrigin, record.ID)
		view = record
		return nil
	})
	return view, err
}

type queryRower interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// loadEventRecord reads a record or reports ErrInvalid for an unknown identity.
func loadEventRecord(ctx context.Context, db queryRower, id uuid.UUID) (EventRecordView, error) {
	var view EventRecordView
	var recordID uuid.UUID
	var subjectKind, subjectID, relatedKind, relatedID *string
	err := db.QueryRow(ctx, `SELECT id,event_type,occurred_at,subject_kind,subject_id::text,related_kind,related_id::text FROM notification_event_records WHERE id=$1`, id).Scan(
		&recordID, &view.EventType, &view.OccurredAt, &subjectKind, &subjectID, &relatedKind, &relatedID)
	if errors.Is(err, pgx.ErrNoRows) {
		return EventRecordView{}, ErrInvalid
	}
	if err != nil {
		return EventRecordView{}, err
	}
	view.ID = recordID.String()
	if subjectKind != nil && subjectID != nil {
		view.Subject = &Ref{Kind: *subjectKind, ID: *subjectID}
	}
	if relatedKind != nil && relatedID != nil {
		view.Related = &Ref{Kind: *relatedKind, ID: *relatedID}
	}
	return view, nil
}

func recordConsoleLink(publicOrigin, recordID string) string {
	return consoleLink(publicOrigin, routeNotifications) + "?recordId=" + url.QueryEscape(recordID)
}

// ResumeSink clears a sink's pause and failure run so deliveries resume, and
// reports how many events were dropped while it was paused (they are not
// replayed). Resuming a sink that is not paused changes nothing and leaves no
// audit row.
func (s *Service) ResumeSink(ctx context.Context, session auth.Session, sinkID string) (SinkView, error) {
	id, err := canonicalid.Read(sinkID)
	if err != nil {
		return SinkView{}, ErrInvalid
	}
	var view SinkView
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := s.authorize(ctx, tx, session, true); err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		var kind string
		var createdAt time.Time
		var pausedAt *time.Time
		err = tx.QueryRow(ctx, `SELECT kind,created_at,paused_at FROM notification_sinks WHERE id=$1 FOR UPDATE`, id).Scan(&kind, &createdAt, &pausedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalid
		}
		if err != nil {
			return err
		}
		view = SinkView{ID: id.String(), Kind: kind, CreatedAt: createdAt}
		if pausedAt == nil {
			return nil
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM notification_paused_drops WHERE sink_id=$1 AND dropped_at>=$2`, id, *pausedAt).Scan(&view.DroppedWhilePaused); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE notification_sinks SET paused_at=NULL,consecutive_failures=0,failure_run_started_at=NULL WHERE id=$1`, id); err != nil {
			return err
		}
		actor, _ := canonicalid.Read(session.UserID)
		if _, err := tx.Exec(ctx, `INSERT INTO notification_audit_events(action,actor_user_id,sink_id,occurred_at) VALUES('sink-resumed',$1,$2,$3)`, actor, id, now); err != nil {
			return err
		}
		return linkAgentEffect(ctx, tx, nil, id)
	})
	return view, err
}

// errSinkPaused is returned for a delivery to a paused sink. The event leaves a
// drop receipt; it is not a new failure of the sink.
var errSinkPaused = errors.New("notification sink is paused")

// recordPausedDrop notes that an event was skipped because its sink is paused.
func recordPausedDrop(ctx context.Context, db interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}, subscriptionID, recordID uuid.UUID) error {
	_, err := db.Exec(ctx, `INSERT INTO notification_paused_drops(sink_id,event_record_id,dropped_at)
		SELECT sink_id,$2,clock_timestamp() FROM notification_subscriptions WHERE id=$1 ON CONFLICT DO NOTHING`, subscriptionID, recordID)
	return err
}

// recordFailedDelivery counts one delivery that exhausted its retries. The sink
// pauses only after sustained failure: the count bound reached and the run
// having started at least the manifest's span ago.
func (dispatcher *Dispatcher) recordFailedDelivery(ctx context.Context, subscriptionID uuid.UUID, limits outbox.NotificationLimits) error {
	stampCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err := dispatcher.pool.Exec(stampCtx, `UPDATE notification_sinks SET consecutive_failures=consecutive_failures+1,
		failure_run_started_at=COALESCE(failure_run_started_at,clock_timestamp()),
		paused_at=CASE WHEN paused_at IS NULL AND consecutive_failures+1>=$2
			AND clock_timestamp()-COALESCE(failure_run_started_at,clock_timestamp())>=make_interval(secs => $3) THEN clock_timestamp() ELSE paused_at END
		WHERE id=(SELECT sink_id FROM notification_subscriptions WHERE id=$1)`, subscriptionID, limits.PauseAfterFailedDeliveries, limits.PauseAfter.Seconds())
	return err
}

// recordSinkSuccess ends a failure run. A sink that another instance paused in
// the meantime keeps its pause and failure state until an explicit resume, so
// the pause invariant (a paused sink has a failure run) always holds.
func recordSinkSuccess(ctx context.Context, tx pgx.Tx, subscriptionID uuid.UUID) error {
	_, err := tx.Exec(ctx, `UPDATE notification_sinks SET consecutive_failures=0,failure_run_started_at=NULL WHERE consecutive_failures<>0 AND paused_at IS NULL AND id=(SELECT sink_id FROM notification_subscriptions WHERE id=$1)`, subscriptionID)
	return err
}

// webhookPayload is the version 2 signed webhook document.
func webhookPayload(eventType, recordID, publicOrigin string, record *EventRecordView, fallbackOccurredAt time.Time, facts ...emailtmpl.Fact) ([]byte, error) {
	payload := map[string]any{
		"schemaVersion": WebhookSchemaVersion,
		"eventType":     eventType,
		"eventRecordId": recordID,
		"occurredAt":    fallbackOccurredAt.UTC().Format(time.RFC3339Nano),
		"subject":       nil,
		"related":       nil,
		"consoleUrl":    deliveryConsoleLink(publicOrigin, eventType, recordID),
	}
	if record != nil {
		payload["occurredAt"] = record.OccurredAt.UTC().Format(time.RFC3339Nano)
		if record.Subject != nil {
			payload["subject"] = record.Subject
		}
		if record.Related != nil {
			payload["related"] = record.Related
		}
	}
	if len(facts) > 0 {
		values := make(map[string]string, len(facts))
		for _, fact := range facts {
			values[fact.Label] = fact.Value
		}
		payload["facts"] = values
	}
	return json.Marshal(payload)
}
