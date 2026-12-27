//go:build !no_testdb

package command

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/micromdm/plist"
)

// awaitVerificationWaiter returns the backend waiting for a lock that holder
// has. A worker that ends first fails the test.
func awaitVerificationWaiter(ctx context.Context, t *testing.T, pool *pgxpool.Pool, holder uint32, done <-chan error, name string) uint32 {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiter uint32
		err := pool.QueryRow(ctx, `SELECT pid FROM pg_stat_activity WHERE $1::int = ANY(pg_blocking_pids(pid)) LIMIT 1`, int64(holder)).Scan(&waiter)
		if err == nil {
			return waiter
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatalf("observe what waits for %s: %v", name, err)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%s did not wait for its lock: %v", name, ctx.Err())
		case err := <-done:
			t.Fatalf("%s ended before it waited: %v", name, err)
		case <-ticker.C:
		}
	}
}

func receiveVerificationWorker(ctx context.Context, t *testing.T, done <-chan error, name string) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("%s = %v", name, err)
		}
	case <-ctx.Done():
		t.Fatalf("%s did not finish: %v", name, ctx.Err())
	}
}

func verificationQueries(ctx context.Context, t *testing.T, pool *pgxpool.Pool, enrolment, deliveryID uuid.UUID) (commands, attempts int, state string) {
	t.Helper()
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='InstalledApplicationList'),
		verification_attempts,verification_state FROM mdm_enterprise_application_deliveries WHERE id=$2`, enrolment, deliveryID).Scan(&commands, &attempts, &state); err != nil {
		t.Fatal(err)
	}
	return commands, attempts, state
}

// A Mac answers a requested inventory while maintenance is about to ask for
// the same delivery again. The poll holds its enrolment and then takes the
// delivery; maintenance must take them in that order too, or one of the two is
// ended as a deadlock victim and the Mac's answer or the sweep is refused.
func TestEnterpriseVerificationRetryDoesNotDeadlockWithADevicePoll(t *testing.T) {
	t.Parallel()
	queue, now, enrolment, deliveryID, verificationUUID, pool := seedAcknowledgedEnterpriseDelivery(t, "retry-lock-order")
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	requested := uuid.NewString()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": requested, "Command": map[string]any{"RequestType": "InstalledApplicationList"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: requested, RequestType: "InstalledApplicationList", Raw: raw, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if reply, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: verificationUUID, Status: "Acknowledged", Raw: installedListPlist(t, "")}); err != nil || reply.Command == nil || reply.Command.UUID != requested {
		t.Fatalf("next command = %#v, %v; want the requested inventory", reply.Command, err)
	}
	// The delivery's own query is answered and due to be asked again.
	*now = now.Add(time.Minute)
	answer := installedListPlist(t, "1.2.3")

	holder, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.WithoutCancel(ctx)) }()
	var held uuid.UUID
	if err := holder.QueryRow(ctx, `SELECT q.id FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1 FOR UPDATE OF q`, requested).Scan(&held); err != nil {
		t.Fatal(err)
	}
	// The poll has its enrolment and waits for the entry it answers.
	polled := make(chan error, 1)
	go func() {
		_, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: requested, Status: "Acknowledged", Raw: answer})
		polled <- err
	}()
	poll := awaitVerificationWaiter(ctx, t, pool, holder.Conn().PgConn().PID(), polled, "the poll")
	retried := make(chan error, 1)
	go func() { retried <- queue.RetryEnterpriseVerification(ctx) }()
	awaitVerificationWaiter(ctx, t, pool, poll, retried, "the retry")
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	receiveVerificationWorker(ctx, t, polled, "the poll")
	receiveVerificationWorker(ctx, t, retried, "the retry")
	// The answer verified the delivery, so the retry had nothing left to ask.
	if commands, attempts, state := verificationQueries(ctx, t, pool, enrolment, deliveryID); state != "installed" || commands != 2 || attempts != 1 {
		t.Fatalf("state=%s inventory commands=%d attempts=%d, want installed/2/1", state, commands, attempts)
	}
}

// Two maintenance workers can read the same due delivery. The one that comes
// second must see the first one's query and ask nothing, or the Mac is asked
// twice and the bounded short-spaced attempts are spent at once.
func TestEnterpriseVerificationRetryAsksOnceForOneDueDelivery(t *testing.T) {
	t.Parallel()
	queue, now, enrolment, deliveryID, verificationUUID, pool := seedAcknowledgedEnterpriseDelivery(t, "retry-once")
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: verificationUUID, Status: "Acknowledged", Raw: installedListPlist(t, "")}); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Minute)

	// The first worker has asked again and not committed yet. Its lock on the
	// answered queue entry is left out: that lock is gone once it commits, and
	// it never changes the entry, so a worker that read the delivery as due
	// beforehand is not told.
	first, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := mdmboundary.LockTargetMutationScope(ctx, first, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); err != nil {
		t.Fatal(err)
	}
	if err := enqueueEnterpriseVerification(ctx, first, pgconv.UUID(enrolment), pgconv.UUID(deliveryID), *now); err != nil {
		t.Fatal(err)
	}
	second := make(chan error, 1)
	go func() { second <- queue.RetryEnterpriseVerification(ctx) }()
	awaitVerificationWaiter(ctx, t, pool, first.Conn().PgConn().PID(), second, "the second worker")
	if err := first.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	receiveVerificationWorker(ctx, t, second, "the second worker")
	// The first query after the acknowledgement, and one retry.
	if commands, attempts, state := verificationQueries(ctx, t, pool, enrolment, deliveryID); commands != 2 || attempts != 2 || state != "acknowledged" {
		t.Fatalf("inventory commands=%d attempts=%d state=%s, want 2/2/acknowledged", commands, attempts, state)
	}
}

// A delivery that was due when the sweep listed it can pass its deadline while
// the retry waits for the enrolment. The window is over then, so nothing is
// asked and the deadline sweep closes the delivery.
func TestEnterpriseVerificationRetryAsksNothingPastTheDeadline(t *testing.T) {
	t.Parallel()
	checkVerificationRetryDeadline(t, "enrolment")
}

func TestEnterpriseVerificationRetryStopsAtDeadlineAfterDeliveryLock(t *testing.T) {
	t.Parallel()
	checkVerificationRetryDeadline(t, "delivery")
}

func checkVerificationRetryDeadline(t *testing.T, lock string) {
	t.Helper()
	queue, now, enrolment, deliveryID, verificationUUID, pool := seedAcknowledgedEnterpriseDelivery(t, "retry-deadline-"+lock)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: verificationUUID, Status: "Acknowledged", Raw: installedListPlist(t, "")}); err != nil {
		t.Fatal(err)
	}
	listed, late := now.Add(time.Minute), now.Add(enterpriseVerificationDeadline+time.Minute)
	var clock atomic.Pointer[time.Time]
	clock.Store(&listed)
	queue.now = func() time.Time { return *clock.Load() }

	holder, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.WithoutCancel(ctx)) }()
	if lock == "delivery" {
		if err := holder.QueryRow(ctx, `SELECT verification_deadline FROM mdm_enterprise_application_deliveries WHERE id=$1 FOR UPDATE`, deliveryID).Scan(&late); err != nil {
			t.Fatal(err)
		}
	} else if _, err := mdmboundary.LockTargetMutationScope(ctx, holder, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); err != nil {
		t.Fatal(err)
	}
	retried := make(chan error, 1)
	go func() { retried <- queue.RetryEnterpriseVerification(ctx) }()
	awaitVerificationWaiter(ctx, t, pool, holder.Conn().PgConn().PID(), retried, "the retry")
	clock.Store(&late)
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	receiveVerificationWorker(ctx, t, retried, "the retry")
	if commands, attempts, state := verificationQueries(ctx, t, pool, enrolment, deliveryID); commands != 1 || attempts != 1 || state != "acknowledged" {
		t.Fatalf("inventory commands=%d attempts=%d state=%s, want 1/1/acknowledged", commands, attempts, state)
	}
}
