package groups

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
)

// statementTally counts the statements a pool sends. A batched statement
// counts as one, so moving a loop into a batch does not hide it.
type statementTally struct {
	mu     sync.Mutex
	counts map[string]int
}

func (l *statementTally) add(sql string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts == nil {
		l.counts = map[string]int{}
	}
	l.counts[strings.Join(strings.Fields(sql), " ")]++
}

func (l *statementTally) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	l.add(data.SQL)
	return ctx
}
func (*statementTally) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
func (*statementTally) TraceBatchStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceBatchStartData) context.Context {
	return ctx
}
func (l *statementTally) TraceBatchQuery(_ context.Context, _ *pgx.Conn, data pgx.TraceBatchQueryData) {
	l.add(data.SQL)
}
func (*statementTally) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData) {}

// take returns the counts since the last take.
func (l *statementTally) take() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	counts := l.counts
	l.counts = nil
	return counts
}

// A group edit must not ask the database more for each device that joins or
// leaves, and must still publish what each of them published on its own: one
// event record, one delivery and outbox record for each subscription that
// wants it, in the order of the changes, up to the fleet's allowance.
func TestMembershipNotificationStatementsDoNotGrowWithTheGroup(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := h.ApplicationPool().Exec(ctx, query, args...)
		must(err)
	}
	list := func(query string, args ...any) []string {
		t.Helper()
		rows, err := h.ApplicationPool().Query(ctx, query, args...)
		must(err)
		out, err := pgx.CollectRows(rows, pgx.RowTo[string])
		must(err)
		return out
	}
	owner := seedGroupSession(ctx, t, h, "owner")
	tally := &statementTally{}
	config := h.ApplicationPool().Config()
	config.ConnConfig.Tracer = tally
	pool, err := pgxpool.NewWithConfig(ctx, config)
	must(err)
	t.Cleanup(pool.Close)
	service := NewService(pool, Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 4096, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 100})

	endpoints := func(count int) []string {
		ids := make([]string, count)
		for i := range ids {
			ids[i] = seedGroupEndpoint(ctx, t, h, owner.UserID, uuid.NewString())
		}
		slices.Sort(ids)
		return ids
	}
	create := func(name string) string {
		t.Helper()
		created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: name, IdempotencyDigest: testDigest(name), RequestFingerprint: testDigest(name + "-request")})
		must(err)
		return created.Group.ID
	}
	group, other := create("Studio"), create("Elsewhere")
	revise := func(name string, ids []string) map[string]int {
		t.Helper()
		tally.take()
		_, err := service.Revise(ctx, ReviseInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: group, Name: "Studio", EndpointIDs: ids, IdempotencyDigest: testDigest(name), RequestFingerprint: testDigest(name + "-request")})
		must(err)
		return tally.take()
	}

	const joined, left = "group.member-joined", "group.member-left"
	// subscribe adds one sink and its subscriptions, limited to a group if one
	// is named, and returns the subscription for each event.
	subscribe := func(limitedTo string, paused bool, events ...string) map[string]string {
		t.Helper()
		sink := uuid.New()
		exec(`INSERT INTO notification_sinks(id,kind,destination_source,created_by_user_id,created_at,failure_run_started_at,paused_at) SELECT $1,'email','process-configuration',$2,now(),paused.at,paused.at FROM (SELECT CASE WHEN $3::boolean THEN now() END) AS paused(at)`, sink, owner.UserID, paused)
		ids := map[string]string{}
		for _, event := range events {
			id := uuid.NewString()
			exec(`INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at,group_scoped) VALUES($1,$2,$3,$4,clock_timestamp(),$5)`, id, sink, event, owner.UserID, limitedTo != "")
			if limitedTo != "" {
				exec(`INSERT INTO notification_subscription_groups(subscription_id,group_id) VALUES($1,$2)`, id, limitedTo)
			}
			ids[event] = id
		}
		return ids
	}
	// The first change comes before any subscription, so it publishes nothing.
	current := endpoints(2)
	revise("first", current)
	fleet, limited := subscribe("", false, joined, left), subscribe(group, false, joined)
	subscribe(other, false, joined, left)
	subscribe("", true, joined, left)
	wanting := map[string][]string{joined: {fleet[joined], limited[joined]}, left: {fleet[left]}}
	slices.Sort(wanting[joined])

	// swap replaces every member and checks what that published. It returns
	// the statements and the deliveries that the change asks for, in order.
	swap := func(name string, count int) (map[string]int, []string) {
		t.Helper()
		// Other rows of an earlier change must not count for this one.
		exec(`UPDATE outbox_events SET available_at=available_at-interval '1 hour' WHERE topic='notification.delivery-requested'`)
		before := list(`SELECT id::text FROM notification_event_records`)
		next := endpoints(count)
		statements := revise(name, next)

		records := list(`SELECT event_type||' '||subject_kind||' '||subject_id||' '||related_kind||' '||related_id FROM notification_event_records WHERE id::text<>ALL($1::text[]) ORDER BY occurred_at,id`, before)
		var want []string
		for _, id := range next {
			want = append(want, joined+" device "+id+" group "+group)
		}
		// Those that left come after those that joined, in no set order.
		if len(records) != count+len(current) || !reflect.DeepEqual(records[:count], want) {
			t.Fatalf("%s: event records = %v, want %v and then those that left", name, records, want)
		}
		for _, id := range current {
			if !slices.Contains(records[count:], left+" device "+id+" group "+group) {
				t.Fatalf("%s: no event for %s leaving in %v", name, id, records)
			}
		}
		current = next

		var asked []string
		for _, record := range list(`SELECT id::text||' '||event_type FROM notification_event_records WHERE id::text<>ALL($1::text[]) ORDER BY occurred_at,id`, before) {
			id, event, _ := strings.Cut(record, " ")
			for _, subscription := range wanting[event] {
				asked = append(asked, subscription+" "+id)
			}
		}
		if dropped := list(`SELECT event_record_id::text FROM notification_paused_drops WHERE event_record_id::text<>ALL($1::text[])`, before); len(dropped) != len(records) {
			t.Fatalf("%s: paused sink counted %d events, want %d", name, len(dropped), len(records))
		}
		return statements, asked
	}
	// queued lists the deliveries of the last change in the order the outbox
	// hands them out, each linked to its own outbox record.
	queued := func() []string {
		return list(`SELECT delivery.subscription_id||' '||delivery.event_record_id
 FROM outbox_events event JOIN notification_deliveries delivery ON delivery.outbox_event_id=event.id
 WHERE event.topic='notification.delivery-requested' AND NOT event.urgent AND event.available_at>clock_timestamp()-interval '30 minutes'
  AND event.payload=jsonb_build_object('subscriptionId',delivery.subscription_id::text,'eventRecordId',delivery.event_record_id::text)
 ORDER BY event.available_at,event.id`)
	}

	swap("warm", 2)
	few, asked := swap("few", 2)
	if got := queued(); !reflect.DeepEqual(got, asked) {
		t.Fatalf("two devices: queued %v, want %v", got, asked)
	}
	// The next change has six joining and two leaving, the one after it six of each.
	swap("grow", 6)
	many, asked := swap("many", 6)
	if got := queued(); !reflect.DeepEqual(got, asked) {
		t.Fatalf("six devices: queued %v, want %v", got, asked)
	}

	// Only four deliveries are left in this minute: the first four go out and
	// each other one leaves a receipt.
	limits, err := outbox.NotificationLimitsV1()
	must(err)
	const room = 4
	exec(`INSERT INTO notification_delivery_rate_windows(window_started_at,delivered_count)
 SELECT date_trunc('minute',clock_timestamp())+step*interval '1 minute',$1 FROM generate_series(0,2) AS step
 ON CONFLICT (window_started_at) DO UPDATE SET delivered_count=EXCLUDED.delivered_count`, limits.FleetDeliveriesPerMinute-room)
	_, asked = swap("full", 2)
	if got := queued(); !reflect.DeepEqual(got, asked[:room]) {
		t.Fatalf("nearly full minute: queued %v, want the first %d of %v", got, room, asked)
	}
	dropped := list(`SELECT subscription_id||' '||event_record_id FROM notification_delivery_rate_drops`)
	rest := slices.Clone(asked[room:])
	slices.Sort(dropped)
	slices.Sort(rest)
	if !reflect.DeepEqual(dropped, rest) {
		t.Fatalf("rate drops = %v, want %v", dropped, rest)
	}
	if full := list(`SELECT delivered_count::text FROM notification_delivery_rate_windows WHERE delivered_count>=$1`, limits.FleetDeliveriesPerMinute); len(full) != 1 {
		t.Fatalf("full minutes = %v, want one", full)
	}

	for statement, count := range many {
		if count > few[statement] {
			t.Errorf("six devices joining and leaving ran this %d times, two ran it %d times: %s", count, few[statement], statement)
		}
	}
}
