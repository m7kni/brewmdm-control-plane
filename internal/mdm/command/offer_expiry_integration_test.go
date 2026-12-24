//go:build !no_testdb

package command

import (
	"context"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestOfferExpiresWhilePollWaitsForQueueLock(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	seed := startPriorityHarness(ctx, t)
	for _, state := range []string{"queued", "in_flight"} {
		t.Run(state, func(t *testing.T) {
			f := newPriorityFixture(ctx, t, seed, "offer-expiry-"+state)
			pool := f.queue.Pool()
			start := time.Now().UTC().Truncate(time.Microsecond)
			expiry := start.Add(time.Minute)
			var clock atomic.Pointer[time.Time]
			clock.Store(&start)
			f.queue.now = func() time.Time { return *clock.Load() }
			first := uuid.NewString()
			if err := f.queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: f.id, UUID: first, RequestType: "ProfileList", Raw: []byte(first), ExpiresAt: expiry}); err != nil {
				t.Fatal(err)
			}
			if state == "in_flight" {
				f.pollExpect(first)
			}
			next := f.enqueue("DeviceInformation")

			holder, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = holder.Rollback(context.WithoutCancel(ctx)) }()
			var id uuid.UUID
			if err := holder.QueryRow(ctx, `SELECT q.id FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
				WHERE c.command_uuid=$1 FOR UPDATE OF q`, first).Scan(&id); err != nil {
				t.Fatal(err)
			}
			var reply Reply
			done := make(chan error, 1)
			go func() {
				var pollErr error
				reply, pollErr = f.queue.ReportAndNext(ctx, f.id, Result{Status: "Idle"})
				done <- pollErr
			}()
			awaitVerificationWaiter(ctx, t, pool, holder.Conn().PgConn().PID(), done, "poll")
			clock.Store(&expiry)
			if err := holder.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if reply.Command == nil || reply.Command.UUID != next {
				t.Fatalf("poll offered %s at expiry, want live successor %s", describeOffered(reply), next)
			}
			if got, _ := f.state(first); got != "parked" || f.count(`SELECT count(*) FROM mdm_command_queue_alarms WHERE queue_id=$1 AND alarm_kind='expired'`, id) != 1 {
				t.Fatalf("expired offer state %s, want parked with an expiry alarm", got)
			}
		})
	}
}
