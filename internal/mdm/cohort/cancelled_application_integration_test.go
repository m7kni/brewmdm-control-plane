package cohort

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
)

func TestCancelledCohortApplicationNeedsNewPublication(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, h, owner, _, enrolment := publicationFixture(t)
	app := regressionApp(t, s, h, owner, enrolment)
	request := Request{Workloads: []Proposal{app}}
	_, first := acceptRegression(t, s, owner, request, "")
	if err := s.MaterialiseOne(ctx, first); err != nil {
		t.Fatal(err)
	}

	type delivery struct {
		receipt, id, command, queue uuid.UUID
		wire, state, operation      string
		predecessor                 uuid.NullUUID
	}
	read := func(item string) (d delivery) {
		t.Helper()
		err := s.pool.QueryRow(ctx, `SELECT n.id,n.delivery_id,n.command_id,n.queue_id,c.command_uuid,q.state,n.operation,n.predecessor_id
FROM mdm_cohort_native_receipts n JOIN mdm_enrolment_queue q ON q.id=n.queue_id AND q.command_id=n.command_id AND q.enrolment_id=n.enrolment_id
JOIN mdm_commands c ON c.id=n.command_id WHERE n.outbox_id=$1`, item).
			Scan(&d.receipt, &d.id, &d.command, &d.queue, &d.wire, &d.state, &d.operation, &d.predecessor)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	counts := func(wantReceipts, wantQueue int) {
		t.Helper()
		var receipts, queue int
		err := s.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_cohort_native_receipts WHERE workload_id=$1 AND enrolment_id=$2),
(SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$2)`, app.ID, enrolment).Scan(&receipts, &queue)
		if err != nil || receipts != wantReceipts || queue != wantQueue {
			t.Fatalf("receipt/queue rows = %d/%d, want %d/%d: %v", receipts, queue, wantReceipts, wantQueue, err)
		}
	}
	old := read(first)
	var initialQueue int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment).Scan(&initialQueue); err != nil {
		t.Fatal(err)
	}
	cancel := command.NewCancellation(s.pool, audit.NewPostgresAppender())
	if count, err := cancel.Cancel(ctx, owner, enrolment, uuid.MustParse(old.wire)); err != nil || count != 1 {
		t.Fatalf("cancel queued cohort delivery: count=%d err=%v", count, err)
	}
	old.state = "cancelled"
	if err := s.MaterialisePending(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.MaterialiseOne(ctx, first); err != nil {
		t.Fatal(err)
	}
	counts(1, initialQueue)
	if got := read(first); got != old {
		t.Fatal("worker replay resurrected or replaced the cancelled delivery without a new publication")
	}

	_, next := acceptRegression(t, s, owner, request, "")
	for range 2 {
		if err := s.MaterialiseOne(ctx, next); err != nil {
			t.Fatal(err)
		}
	}
	var state string
	if err := s.pool.QueryRow(ctx, `SELECT state FROM mdm_cohort_outbox WHERE id=$1`, next).Scan(&state); err != nil || state != "materialised" {
		t.Fatalf("explicit republication after cancellation: item state=%q, want materialised: %v", state, err)
	}
	fresh := read(next)
	if fresh.state != "queued" || fresh.operation != "include" || !fresh.predecessor.Valid || fresh.predecessor.UUID != old.receipt ||
		fresh.receipt == old.receipt || fresh.id == old.id || fresh.command == old.command || fresh.queue == old.queue || fresh.wire == old.wire {
		t.Fatal("explicit republication did not create a fresh queued delivery linked to the old receipt")
	}
	counts(2, initialQueue+1)
	if got := read(first); got != old {
		t.Fatal("republication changed the cancelled delivery or the original receipt")
	}
}
