// Package outbox owns transactional, fenced delivery intents. It is distinct
// from audit storage and only accepts its closed event vocabulary.
package outbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/outboxdb"
)

var (
	ErrNoEvent   = errors.New("no outbox event is available")
	ErrLeaseLost = errors.New("outbox lease was lost")
)

type Event interface{ outboxEvent() }

type auditEventRecorded struct{ auditEventID string }

func (auditEventRecorded) outboxEvent() {}

type reportDigestReady struct{ reportDigestID string }

func (reportDigestReady) outboxEvent() {}

type notificationDeliveryRequested struct {
	subscriptionID string
	eventRecordID  string
}

func (notificationDeliveryRequested) outboxEvent() {}

type notificationFanOutRequested struct{ eventRecordID string }

func (notificationFanOutRequested) outboxEvent() {}

// everySubscriptionID was the reserved address of a fan-out. It is no longer
// stored and is not a valid single-subscription address.
const everySubscriptionID = "ffffffff-ffff-8fff-bfff-ffffffffffff"

type urgentEvent struct{ Event }

// Urgent marks a security alert for priority once it is due. Do not use it for
// events a fleet can raise in bulk.
func Urgent(event Event) Event {
	if _, ok := event.(urgentEvent); ok {
		return event
	}
	return urgentEvent{Event: event}
}

// AuditEventRecorded prepares the fixed wake-up intent associated with a
// durable audit record. It carries no caller-provided payload or secret.
func AuditEventRecorded(auditEventID string) (Event, error) {
	if _, err := brewcrypto.ParseRecordIdentity(auditEventID); err != nil {
		return nil, errors.New("audit event identity is invalid")
	}
	return auditEventRecorded{auditEventID: auditEventID}, nil
}

// ReportDigestReady prepares a delivery intent referring only to a durable
// report digest. Documents, recipients and addresses remain in report-owned
// storage and never enter the shared outbox payload.
func ReportDigestReady(reportDigestID string) (Event, error) {
	if _, err := brewcrypto.ParseRecordIdentity(reportDigestID); err != nil {
		return nil, errors.New("report digest identity is invalid")
	}
	return reportDigestReady{reportDigestID: reportDigestID}, nil
}

// NotificationDeliveryRequested carries only the durable subscription and
// source-record identities. The dispatcher reconstructs the safe projection.
func NotificationDeliveryRequested(subscriptionID, eventRecordID string) (Event, error) {
	if _, err := brewcrypto.ParseRecordIdentity(subscriptionID); err != nil || subscriptionID == everySubscriptionID {
		return nil, errors.New("notification subscription identity is invalid")
	}
	if _, err := brewcrypto.ParseRecordIdentity(eventRecordID); err != nil {
		return nil, errors.New("notification event record identity is invalid")
	}
	return notificationDeliveryRequested{subscriptionID: subscriptionID, eventRecordID: eventRecordID}, nil
}

// NotificationFanOutRequested carries only the identity of a durable
// notification event record. Its consumer admits the event for each
// subscription, so a producer takes no lock another producer waits for.
func NotificationFanOutRequested(eventRecordID string) (Event, error) {
	if _, err := brewcrypto.ParseRecordIdentity(eventRecordID); err != nil {
		return nil, errors.New("notification event record identity is invalid")
	}
	return notificationFanOutRequested{eventRecordID: eventRecordID}, nil
}

type Claim struct {
	ID         string
	Generation int64
	Topic      string
	Payload    []byte
	LeaseUntil time.Time
	Attempts   int
}

type PostgresStore struct{}

var notificationLimits = mustNotificationLimits()

func NewPostgresStore() *PostgresStore { return &PostgresStore{} }

func (store *PostgresStore) Enqueue(ctx context.Context, tx pgx.Tx, event Event) error {
	_, err := store.EnqueueID(ctx, tx, event)
	return err
}

// EnqueueID uses the existing transactional outbox and returns its durable
// identity when a domain receipt must link to that single delivery intent.
func (store *PostgresStore) EnqueueID(ctx context.Context, tx pgx.Tx, event Event) (string, error) {
	if store == nil || tx == nil {
		return "", errors.New("outbox transaction is required")
	}
	urgent, isUrgent := event.(urgentEvent)
	if isUrgent {
		event = urgent.Event
	}
	topic, payload, err := postgresEvent(event)
	if err != nil {
		return "", err
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return "", err
	}
	queries := outboxdb.New(tx)
	id, err := queries.EnqueueOutboxEvent(ctx, outboxdb.EnqueueOutboxEventParams{
		Topic:       topic,
		Payload:     []byte(payload),
		CreatedAt:   pgconv.Timestamptz(now.UTC()),
		AvailableAt: pgconv.Timestamptz(now.UTC()),
	})
	if err != nil {
		return "", fmt.Errorf("enqueue outbox event: %w", err)
	}
	if !id.Valid {
		return "", errors.New("enqueue outbox event returned invalid identity")
	}
	if isUrgent {
		if err := queries.MarkOutboxEventUrgent(ctx, id); err != nil {
			return "", fmt.Errorf("mark outbox event urgent: %w", err)
		}
	}
	return uuid.UUID(id.Bytes).String(), nil
}

// EnqueueSet writes what EnqueueID writes for each event, in one statement, and
// returns their identities in the same order. Each event is available one
// microsecond after the one before it, so they are claimed in that order.
func (store *PostgresStore) EnqueueSet(ctx context.Context, tx pgx.Tx, events []Event) ([]uuid.UUID, error) {
	if store == nil || tx == nil {
		return nil, errors.New("outbox transaction is required")
	}
	if len(events) == 0 {
		return nil, nil
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return nil, err
	}
	ids, topics, payloads := make([]uuid.UUID, len(events)), make([]string, len(events)), make([]string, len(events))
	times, urgencies := make([]time.Time, len(events)), make([]bool, len(events))
	for i, event := range events {
		if urgent, ok := event.(urgentEvent); ok {
			event, urgencies[i] = urgent.Event, true
		}
		if topics[i], payloads[i], err = postgresEvent(event); err != nil {
			return nil, err
		}
		ids[i], times[i] = uuid.New(), now.Add(time.Duration(i)*time.Microsecond)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO outbox_events(id,topic,payload,created_at,available_at,urgent)
 SELECT event.id,event.topic,event.payload::jsonb,event.at,event.at,event.urgent
 FROM unnest($1::uuid[],$2::text[],$3::text[],$4::timestamptz[],$5::boolean[]) AS event(id,topic,payload,at,urgent)`, ids, topics, payloads, times, urgencies); err != nil {
		return nil, fmt.Errorf("enqueue outbox events: %w", err)
	}
	return ids, nil
}

// Claim leases a due event with SKIP LOCKED, preferring urgent to ordinary
// events. PostgreSQL supplies the single clock reading used for each claim.
func (store *PostgresStore) Claim(ctx context.Context, tx pgx.Tx, lease time.Duration) (Claim, error) {
	return store.claim(ctx, tx, lease, allTopics())
}

// claim is Claim restricted to the given topics.
func (store *PostgresStore) claim(ctx context.Context, tx pgx.Tx, lease time.Duration, topics []string) (Claim, error) {
	if store == nil || tx == nil || lease <= 0 {
		return Claim{}, ErrNoEvent
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return Claim{}, err
	}
	leaseUntil := now.Add(lease)
	var claimed struct {
		ID              pgtype.UUID
		LeaseGeneration int64
		Topic           string
		Payload         []byte
		Attempts        int
	}
	err = tx.QueryRow(ctx, `WITH candidate AS (
		SELECT id FROM outbox_events AS event
		WHERE event.delivered_at IS NULL AND event.dead_lettered_at IS NULL
		  AND event.available_at <= $2 AND (event.lease_until IS NULL OR event.lease_until <= $2)
		  AND event.topic = ANY($3::text[])
		ORDER BY event.urgent DESC,event.available_at,event.id FOR UPDATE SKIP LOCKED LIMIT 1
	) UPDATE outbox_events AS event SET lease_generation=event.lease_generation+1,
		attempts=event.attempts+1,lease_until=$1 FROM candidate WHERE event.id=candidate.id
		RETURNING event.id,event.lease_generation,event.topic,event.payload,event.attempts`, pgconv.Timestamptz(leaseUntil.UTC()), pgconv.Timestamptz(now.UTC()), topics).Scan(&claimed.ID, &claimed.LeaseGeneration, &claimed.Topic, &claimed.Payload, &claimed.Attempts)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Claim{}, ErrNoEvent
		}
		return Claim{}, fmt.Errorf("claim outbox event: %w", err)
	}
	if !claimed.ID.Valid {
		return Claim{}, ErrNoEvent
	}
	return Claim{ID: uuid.UUID(claimed.ID.Bytes).String(), Generation: claimed.LeaseGeneration, Topic: claimed.Topic, Payload: claimed.Payload, LeaseUntil: leaseUntil, Attempts: claimed.Attempts}, nil
}

// Read the clock only after acquiring the row. An UPDATE that waits for
// another transaction could otherwise settle an already expired lease.
func lockedCompletionTime(ctx context.Context, tx pgx.Tx, id uuid.UUID, generation int64) (time.Time, error) {
	var now time.Time
	err := tx.QueryRow(ctx, `WITH held AS MATERIALIZED (
 SELECT id FROM outbox_events WHERE id=$1 AND lease_generation=$2 FOR NO KEY UPDATE
) SELECT clock_timestamp() FROM held`, id, generation).Scan(&now)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, ErrLeaseLost
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("lock outbox event for completion: %w", err)
	}
	return now.UTC(), nil
}

// MarkDeadLetter terminally stops a fenced delivery after its dispatcher has
// exhausted the topic's bounded retry policy.
func (store *PostgresStore) MarkDeadLetter(ctx context.Context, tx pgx.Tx, eventID string, generation int64) error {
	if store == nil || tx == nil || generation < 1 {
		return ErrLeaseLost
	}
	id, err := canonicalid.Read(eventID)
	if err != nil {
		return ErrLeaseLost
	}
	now, err := lockedCompletionTime(ctx, tx, id, generation)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE outbox_events SET dead_lettered_at=$1 WHERE id=$2 AND lease_generation=$3 AND lease_until>$1 AND delivered_at IS NULL AND dead_lettered_at IS NULL`, now, id, generation)
	if err != nil {
		return fmt.Errorf("dead-letter outbox event: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrLeaseLost
	}
	return nil
}

// ScheduleRetry preserves the lease-generation fence and makes a failed
// notification unavailable until an increasing, bounded delay has elapsed.
func (store *PostgresStore) ScheduleRetry(ctx context.Context, tx pgx.Tx, eventID string, generation int64, attempts int) error {
	if store == nil || tx == nil || generation < 1 {
		return ErrLeaseLost
	}
	id, err := canonicalid.Read(eventID)
	if err != nil {
		return ErrLeaseLost
	}
	now, err := lockedCompletionTime(ctx, tx, id, generation)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE outbox_events SET available_at=$1,lease_until=NULL WHERE id=$2 AND lease_generation=$3 AND lease_until>$4 AND delivered_at IS NULL AND dead_lettered_at IS NULL`, now.Add(notificationLimits.RetryDelay(attempts)), id, generation, now)
	if err != nil {
		return fmt.Errorf("schedule outbox retry: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrLeaseLost
	}
	return nil
}

func (store *PostgresStore) remainingLease(ctx context.Context, database outboxdb.DBTX, eventID string, generation int64) (time.Duration, error) {
	if store == nil || database == nil || generation < 1 {
		return 0, ErrLeaseLost
	}
	parsedID, err := canonicalid.Read(eventID)
	if err != nil {
		return 0, ErrLeaseLost
	}
	remainingMicroseconds, err := outboxdb.New(database).RemainingOutboxLeaseMicroseconds(ctx, outboxdb.RemainingOutboxLeaseMicrosecondsParams{
		ID: pgtype.UUID{Bytes: parsedID, Valid: true}, LeaseGeneration: generation,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, ErrLeaseLost
		}
		return 0, fmt.Errorf("read remaining outbox lease: %w", err)
	}
	if remainingMicroseconds <= 0 || remainingMicroseconds > math.MaxInt64/int64(time.Microsecond) {
		return 0, ErrLeaseLost
	}
	return time.Duration(remainingMicroseconds) * time.Microsecond, nil
}

func (store *PostgresStore) MarkDelivered(ctx context.Context, tx pgx.Tx, eventID string, generation int64) error {
	if store == nil || tx == nil || generation < 1 {
		return ErrLeaseLost
	}
	parsedID, err := canonicalid.Read(eventID)
	if err != nil {
		return ErrLeaseLost
	}
	now, err := lockedCompletionTime(ctx, tx, parsedID, generation)
	if err != nil {
		return err
	}
	_, err = outboxdb.New(tx).MarkOutboxEventDelivered(ctx, outboxdb.MarkOutboxEventDeliveredParams{
		DeliveredAt:     pgconv.Timestamptz(now.UTC()),
		ID:              pgtype.UUID{Bytes: parsedID, Valid: true},
		LeaseGeneration: generation,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrLeaseLost
		}
		return fmt.Errorf("mark outbox event delivered: %w", err)
	}
	return nil
}

func postgresEvent(event Event) (string, string, error) {
	switch typed := event.(type) {
	case auditEventRecorded:
		return "audit.event-recorded", `{"auditEventId":"` + typed.auditEventID + `"}`, nil
	case reportDigestReady:
		return "report.digest-ready", `{"reportDigestId":"` + typed.reportDigestID + `"}`, nil
	case notificationDeliveryRequested:
		payload, err := json.Marshal(notificationDeliveryRequestedPayload{SubscriptionID: typed.subscriptionID, EventRecordID: typed.eventRecordID})
		if err != nil {
			return "", "", errors.New("outbox event is invalid")
		}
		return TopicNotificationDeliveryRequested.String(), string(payload), nil
	case notificationFanOutRequested:
		return TopicNotificationFanOutRequested.String(), `{"eventRecordId":"` + typed.eventRecordID + `"}`, nil
	default:
		return "", "", errors.New("outbox event is invalid")
	}
}
