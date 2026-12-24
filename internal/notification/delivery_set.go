package notification

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// GroupMemberChange is one device or agentless enrolment that joined or left a
// group.
type GroupMemberChange struct {
	Kind   string
	ID     uuid.UUID
	Joined bool
}

// PublishGroupMembersInTx publishes one event for each change through the
// caller's transaction. It writes what PublishSubjectInTx writes for each of
// them in turn, in a fixed number of statements. Every event is new, so there
// is no earlier delivery to coalesce with.
func PublishGroupMembersInTx(ctx context.Context, tx pgx.Tx, group uuid.UUID, changes []GroupMemberChange) error {
	if tx == nil {
		return ErrUnavailable
	}
	if len(changes) == 0 {
		return nil
	}
	var names []string
	seen := map[EventType]bool{}
	events := make([]EventType, len(changes))
	for i, change := range changes {
		if member := (&Ref{Kind: change.Kind, ID: change.ID.String()}); !member.valid() {
			return ErrInvalid
		}
		events[i] = GroupMemberLeft
		if change.Joined {
			events[i] = GroupMemberJoined
		}
		if !seen[events[i]] {
			seen[events[i]] = true
			names = append(names, string(events[i]))
		}
	}
	type subscriber struct {
		ID      uuid.UUID
		Event   string
		Paused  bool
		InScope bool
	}
	// A subscription limited to groups wants a membership event when it names
	// the group itself, as subscriptionMatchesGroups decides for one event.
	rows, err := tx.Query(ctx, `SELECT subscription.id,subscription.event_type,sink.paused_at IS NOT NULL,
 NOT subscription.group_scoped OR EXISTS(SELECT 1 FROM notification_subscription_groups named WHERE named.subscription_id=subscription.id AND named.group_id=$2)
 FROM notification_subscriptions subscription JOIN notification_sinks sink ON sink.id=subscription.sink_id
 WHERE subscription.event_type=ANY($1::text[]) ORDER BY subscription.id`, names, group)
	if err != nil {
		return err
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[subscriber])
	if err != nil {
		return err
	}
	subscribers := map[EventType][]subscriber{}
	for _, next := range found {
		subscribers[EventType(next.Event)] = append(subscribers[EventType(next.Event)], next)
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	var records, members, wanted, pausedSubscriptions, pausedRecords []uuid.UUID
	var recordEvents, kinds []string
	var times []time.Time
	var intents []deliveryIntent
	locked := map[uuid.UUID]bool{}
	for i, change := range changes {
		// An event that nobody subscribes to leaves no record.
		if len(subscribers[events[i]]) == 0 {
			continue
		}
		record := uuid.New()
		// The records keep the order of the changes.
		times = append(times, now.Add(time.Duration(len(records))*time.Microsecond))
		records, members = append(records, record), append(members, change.ID)
		recordEvents, kinds = append(recordEvents, string(events[i])), append(kinds, change.Kind)
		for _, next := range subscribers[events[i]] {
			switch {
			case !next.InScope:
			case next.Paused:
				pausedSubscriptions, pausedRecords = append(pausedSubscriptions, next.ID), append(pausedRecords, record)
			default:
				intents = append(intents, deliveryIntent{event: events[i], subscription: next.ID, record: record})
				if !locked[next.ID] {
					locked[next.ID] = true
					wanted = append(wanted, next.ID)
				}
			}
		}
	}
	if len(records) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO notification_event_records(id,event_type,occurred_at,subject_kind,subject_id,related_kind,related_id)
 SELECT event.id,event.event_type,event.occurred_at,event.kind,event.member,$6::text,$7::uuid
 FROM unnest($1::uuid[],$2::text[],$3::timestamptz[],$4::text[],$5::uuid[]) AS event(id,event_type,occurred_at,kind,member)`,
		records, recordEvents, times, kinds, members, SubjectGroup, group); err != nil {
		return err
	}
	if len(pausedRecords) > 0 {
		// A paused sink receives nothing, but each skipped event is counted.
		if _, err := tx.Exec(ctx, `INSERT INTO notification_paused_drops(sink_id,event_record_id,dropped_at)
 SELECT subscription.sink_id,skipped.record,clock_timestamp()
 FROM unnest($1::uuid[],$2::uuid[]) AS skipped(subscription,record)
 JOIN notification_subscriptions subscription ON subscription.id=skipped.subscription ON CONFLICT DO NOTHING`, pausedSubscriptions, pausedRecords); err != nil {
			return err
		}
	}
	if len(intents) == 0 {
		return nil
	}
	// The same locks as PublishInTx: the subscriptions by ID, then the shared
	// rate window, which every other producer waits for.
	tag, err := tx.Exec(ctx, `SELECT id FROM notification_subscriptions WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE`, wanted)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(wanted)) {
		return pgx.ErrNoRows
	}
	return queueDeliveries(ctx, tx, now, intents)
}

// deliveryIntent is one event that one subscription wants.
type deliveryIntent struct {
	event                EventType
	subscription, record uuid.UUID
}

// queueDeliveries admits the intents in order and writes a delivery and its
// outbox record for each one admitted. The caller holds the subscription locks.
func queueDeliveries(ctx context.Context, tx pgx.Tx, now time.Time, intents []deliveryIntent) error {
	admitted, err := admitFleetDeliveries(ctx, tx, now, intents)
	if err != nil || len(admitted) == 0 {
		return err
	}
	ids, subscriptions, records := make([]uuid.UUID, len(admitted)), make([]uuid.UUID, len(admitted)), make([]uuid.UUID, len(admitted))
	for i, intent := range admitted {
		ids[i], subscriptions[i], records[i] = uuid.New(), intent.subscription, intent.record
	}
	rows, err := tx.Query(ctx, `INSERT INTO notification_deliveries(id,subscription_id,event_record_id,created_at)
 SELECT delivery.id,delivery.subscription,delivery.record,$4 FROM unnest($1::uuid[],$2::uuid[],$3::uuid[]) AS delivery(id,subscription,record)
 ON CONFLICT (subscription_id,event_record_id) DO NOTHING RETURNING id`, ids, subscriptions, records, now)
	if err != nil {
		return err
	}
	inserted, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	written := make(map[uuid.UUID]bool, len(inserted))
	for _, id := range inserted {
		written[id] = true
	}
	var deliveries []uuid.UUID
	var events []outbox.Event
	for i, intent := range admitted {
		if !written[ids[i]] {
			continue
		}
		event, err := outbox.NotificationDeliveryRequested(intent.subscription.String(), intent.record.String())
		if err != nil {
			return err
		}
		deliveries, events = append(deliveries, ids[i]), append(events, prioritise(intent.event, event))
	}
	if len(events) == 0 {
		return nil
	}
	queued, err := outbox.NewPostgresStore().EnqueueSet(ctx, tx, events)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE notification_deliveries SET outbox_event_id=queued.event
 FROM unnest($1::uuid[],$2::uuid[]) AS queued(delivery,event) WHERE notification_deliveries.id=queued.delivery`, deliveries, queued)
	return err
}

// admitFleetDeliveries serializes all sinks through one durable per-minute
// bucket and returns the intents it admits, each up to the ceiling of its
// event's admission class. A refused intent is retained as a drop receipt,
// rather than being silently lost or giving each sink its own storm allowance.
func admitFleetDeliveries(ctx context.Context, tx pgx.Tx, now time.Time, intents []deliveryIntent) ([]deliveryIntent, error) {
	window := now.UTC().Truncate(time.Minute)
	if _, err := tx.Exec(ctx, `INSERT INTO notification_delivery_rate_windows(window_started_at,delivered_count) VALUES($1,0) ON CONFLICT DO NOTHING`, window); err != nil {
		return nil, err
	}
	var delivered int
	if err := tx.QueryRow(ctx, `SELECT delivered_count FROM notification_delivery_rate_windows WHERE window_started_at=$1 FOR UPDATE`, window).Scan(&delivered); err != nil {
		return nil, err
	}
	var admitted []deliveryIntent
	var subscriptions, records []uuid.UUID
	for _, intent := range intents {
		if delivered+len(admitted) >= admissionCeiling(eventAdmission[intent.event]) {
			subscriptions, records = append(subscriptions, intent.subscription), append(records, intent.record)
			continue
		}
		admitted = append(admitted, intent)
	}
	if len(records) > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO notification_delivery_rate_drops(window_started_at,subscription_id,event_record_id,dropped_at)
 SELECT $1,refused.subscription,refused.record,$4 FROM unnest($2::uuid[],$3::uuid[]) AS refused(subscription,record)
 ON CONFLICT (subscription_id,event_record_id) DO NOTHING`, window, subscriptions, records, now); err != nil {
			return nil, err
		}
	}
	if len(admitted) == 0 {
		return nil, nil
	}
	_, err := tx.Exec(ctx, `UPDATE notification_delivery_rate_windows SET delivered_count=delivered_count+$2 WHERE window_started_at=$1`, window, len(admitted))
	return admitted, err
}
