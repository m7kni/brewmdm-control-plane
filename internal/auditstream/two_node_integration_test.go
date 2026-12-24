package auditstream

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// heldSender keeps its first batch in flight until release closes.
type heldSender struct {
	recordingSender
	calls   atomic.Int32
	entered chan struct{}
	release chan struct{}
}

func (sender *heldSender) Send(ctx context.Context, target Target, secret []byte, records []Record) error {
	if sender.calls.Add(1) == 1 {
		close(sender.entered)
		select {
		case <-sender.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return sender.recordingSender.Send(ctx, target, secret, records)
}

// deliveryNode is a second server process: its own pool, and its own clock.
func deliveryNode(t *testing.T, config *pgxpool.Config, sender Sender) *Service {
	t.Helper()
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service, err := NewService(Dependencies{Pool: pool, Cipher: maskingCipher{}, Audit: audit.NewPostgresAppender(), Sender: sender, Settings: DefaultSettings()})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestTwoNodesSendABatchOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	f.configure(t)
	want := f.events(t, f.clock.Add(time.Second), 2)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	sender := &heldSender{entered: make(chan struct{}), release: make(chan struct{})}
	first := deliveryNode(t, f.harness.ApplicationPool().Config(), sender)
	second := deliveryNode(t, f.harness.ApplicationPool().Config(), sender)

	type result struct {
		outcome Outcome
		err     error
	}
	delivered := make(chan result, 1)
	go func() {
		outcome, err := first.DeliverOnce(ctx)
		delivered <- result{outcome, err}
	}()
	select {
	case <-sender.entered:
	case got := <-delivered:
		t.Fatalf("first node finished without sending: %+v err=%v", got.outcome, got.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if outcome, err := second.DeliverOnce(ctx); err != nil || !outcome.Idle || outcome.Delivered != 0 {
		t.Fatalf("second node while the first is sending: %+v err=%v, want idle", outcome, err)
	}
	close(sender.release)
	if got := <-delivered; got.err != nil || got.outcome.Delivered != len(want) {
		t.Fatalf("first node: %+v err=%v, want %d delivered", got.outcome, got.err, len(want))
	}
	if got := sender.ids(); !equalIDs(got, want) || f.queued(t) != 0 {
		t.Fatalf("sent %v with %d left, want %v once", got, f.queued(t), want)
	}
}

// Every node compares next_attempt_at with its own idea of now. If the node
// that writes it used its own clock, a fast one would hold the stream back for
// the rest. Here the database clock is two hours ahead of this node's.
func TestTheNextAttemptIsScheduledOnTheDatabaseClock(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	f.configure(t)
	f.events(t, f.clock.Add(time.Second), 1)
	ctx := t.Context()
	for _, statement := range []string{
		"CREATE SCHEMA skewed",
		"CREATE FUNCTION skewed.clock_timestamp() RETURNS timestamptz LANGUAGE sql VOLATILE AS $$SELECT pg_catalog.clock_timestamp()+interval '2 hours'$$",
		"GRANT USAGE ON SCHEMA skewed TO PUBLIC",
		"GRANT EXECUTE ON FUNCTION skewed.clock_timestamp() TO PUBLIC",
	} {
		if _, err := f.harness.AdminPool().Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	config := f.harness.ApplicationPool().Config()
	config.ConnConfig.RuntimeParams["search_path"] = "skewed,public,pg_catalog"
	node := deliveryNode(t, config, f.sender)
	if outcome, err := node.DeliverOnce(ctx); err != nil || outcome.Delivered != 1 {
		t.Fatalf("delivery: %+v err=%v, want one event", outcome, err)
	}
	var onDatabaseClock bool
	if err := f.harness.AdminPool().QueryRow(ctx, "SELECT next_attempt_at > clock_timestamp()+interval '1 hour' FROM audit_stream_destinations").Scan(&onDatabaseClock); err != nil {
		t.Fatal(err)
	}
	if !onDatabaseClock {
		t.Fatal("next attempt was scheduled on the node's clock, not the database's")
	}
}
