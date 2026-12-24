package report

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestScheduleEditDuringGenerationUsesCurrentReportSelection(t *testing.T) {
	t.Parallel()
	for _, change := range []string{"report type", "shorter window", "longer window"} {
		t.Run(change, func(t *testing.T) {
			ctx := t.Context()
			harness := startDigestSchema(t)
			pool := harness.ApplicationPool()
			actor, session, identity := seedScheduleAuthority(ctx, t, harness)
			limits := scheduleTestLimits()
			service, err := NewScheduleService(pool, limits, fixedEmailAvailability{available: true})
			if err != nil {
				t.Fatal(err)
			}
			request := scheduleInputFor(limits, identity)
			if change == "longer window" {
				request.WindowSeconds = 3600
			}
			created, err := service.Create(ctx, actor.String(), session.String(), uuid.NewString(), request)
			if err != nil {
				t.Fatal(err)
			}
			var due, now time.Time
			if err := pool.QueryRow(ctx, `UPDATE report_schedules SET next_due_at=clock_timestamp()-interval '1 second'
WHERE id=$1 RETURNING next_due_at,clock_timestamp()`, created.ID).Scan(&due, &now); err != nil {
				t.Fatal(err)
			}
			request.ExpectedUpdatedAt = created.UpdatedAt.Format(time.RFC3339Nano)
			switch change {
			case "report type":
				request.Types = []Type{OperationOutcomes}
			case "longer window":
				request.WindowSeconds = limits.DefaultWindowSeconds
			case "shorter window":
				request.WindowSeconds /= 2
			}
			worker := DueWorker{Pool: pool, Schedules: NewPostgreSQLScheduleStore(pool), Outbox: NewPostgreSQLDigestOutboxWriter()}
			worker.Generator = recipientLeaseGenerator(func(ctx context.Context, input Inputs) (Document, error) {
				if _, err := service.Update(ctx, actor.String(), session.String(), uuid.NewString(), created.ID, request); err != nil {
					t.Fatal(err)
				}
				return fixedDigestGenerator{}.Generate(ctx, input)
			})
			if prepared, err := worker.RunNextDue(ctx, now); prepared || !errors.Is(err, ErrUnavailable) {
				t.Fatalf("obsolete digest prepared=%t, err=%v", prepared, err)
			}
			worker.Generator = recipientLeaseGenerator(func(ctx context.Context, input Inputs) (Document, error) {
				if input.Type != request.Types[0] || !input.Window.End.Equal(due) || input.Window.End.Sub(input.Window.Start).Seconds() != float64(request.WindowSeconds) {
					t.Fatalf("reclaimed wrong report or occurrence: %+v", input)
				}
				return fixedDigestGenerator{}.Generate(ctx, input)
			})
			if prepared, err := worker.RunNextDue(ctx, now); !prepared || err != nil {
				t.Fatalf("current digest prepared=%t, err=%v", prepared, err)
			}
			var count int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE topic='report.digest-ready'`).Scan(&count); err != nil || count != 1 {
				t.Fatalf("outbox rows=%d, err=%v", count, err)
			}
		})
	}
}

func TestScheduleRecipientEditInvalidatesOnlyTheUncommittedGrant(t *testing.T) {
	t.Parallel()
	harness := startDigestSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pool := harness.ApplicationPool()
	actor, session, removed := seedScheduleAuthority(ctx, t, harness)
	_, _, kept := seedScheduleAuthority(ctx, t, harness)
	limits := scheduleTestLimits()
	service, err := NewScheduleService(pool, limits, fixedEmailAvailability{available: true})
	if err != nil {
		t.Fatal(err)
	}
	created, err := service.Create(ctx, actor.String(), session.String(), uuid.NewString(), scheduleInputFor(limits, removed, kept))
	if err != nil {
		t.Fatalf("create schedule: %v", err)
	}

	// Make two consecutive fixture occurrences due without waiting or advancing
	// the worker's clock. The worker will derive its own next occurrence.
	var firstDue time.Time
	if err := pool.QueryRow(ctx, `UPDATE report_schedules
SET next_due_at=clock_timestamp() - make_interval(secs => cadence_seconds + 1)
WHERE id=$1::uuid RETURNING next_due_at`, created.ID).Scan(&firstDue); err != nil {
		t.Fatalf("make fixture occurrences due: %v", err)
	}
	current := func() ScheduleView {
		t.Helper()
		list, err := service.List(ctx, actor.String(), session.String(), ScheduleListInput{})
		if err != nil || len(list.Items) != 1 || list.Items[0].ID != created.ID {
			t.Fatalf("list saved schedule: %d items, %v", len(list.Items), err)
		}
		return list.Items[0]
	}
	editDuringGeneration := func(prior ScheduleView, contacts ...uuid.UUID) Generator {
		// Generate is entered after NextDue has captured the old membership,
		// and returns only after the real schedule edit has committed.
		return recipientLeaseGenerator(func(generation context.Context, input Inputs) (Document, error) {
			t.Helper()
			if !input.Window.End.Equal(prior.NextDueAt) {
				t.Fatalf("worker claimed occurrence %s, want %s", input.Window.End, prior.NextDueAt)
			}
			request := scheduleInputFor(limits, contacts...)
			request.ExpectedUpdatedAt = prior.UpdatedAt.Format(time.RFC3339Nano)
			updated, err := service.Update(generation, actor.String(), session.String(), uuid.NewString(), prior.ID, request)
			if err != nil || !updated.NextDueAt.Equal(prior.NextDueAt) {
				t.Fatalf("membership edit changed the due occurrence or failed: due=%s, want %s, err=%v", updated.NextDueAt, prior.NextDueAt, err)
			}
			var saved []string
			for _, r := range updated.Recipients {
				saved = append(saved, r.EmailIdentityID)
			}
			want := slices.Clone(request.RecipientEmailIdentityIDs)
			slices.Sort(want)
			if !slices.Equal(saved, want) {
				t.Fatalf("saved recipient IDs = %v, want %v", saved, want)
			}
			return fixedDigestGenerator{}.Generate(generation, input)
		})
	}
	run := func(generator Generator) (bool, error) {
		t.Helper()
		var now time.Time
		if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal(err)
		}
		worker := DueWorker{Pool: pool, Schedules: NewPostgreSQLScheduleStore(pool), Generator: generator, Outbox: NewPostgreSQLDigestOutboxWriter()}
		return worker.RunNextDue(ctx, now)
	}

	// A distinct write that reverses the selection order must not steal a
	// live lease. This is not an idempotent replay of create.
	if prepared, err := run(editDuringGeneration(current(), kept, removed)); !prepared || err != nil {
		t.Fatalf("unchanged recipient set lost its live lease: prepared=%t, err=%v", prepared, err)
	}
	original := []string{kept.String(), removed.String()}
	slices.Sort(original)
	readCommitted := func(due time.Time, want []string) (digestID, eventID string, receiptAt time.Time) {
		t.Helper()
		var got []string
		err := pool.QueryRow(ctx, `SELECT d.id::text, e.id::text, receipt.recorded_at,
       ARRAY(SELECT email_identity_id::text FROM report_digest_recipients WHERE report_digest_id=d.id ORDER BY email_identity_id)
FROM report_digests d
JOIN report_digest_outbox_receipts receipt ON receipt.report_digest_id=d.id
JOIN outbox_events e ON e.topic='report.digest-ready' AND e.payload->>'reportDigestId'=d.id::text
WHERE d.schedule_id=$1::uuid AND d.due_at=$2`, created.ID, due).Scan(&digestID, &eventID, &receiptAt, &got)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("committed occurrence %s: recipients=%v, want %v, err=%v", due, got, want, err)
		}
		return digestID, eventID, receiptAt
	}
	assertCounts := func(wantOccurrences, wantRecipients int) {
		t.Helper()
		var digests, recipients, receipts, events int
		err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM report_digests),
       (SELECT count(*) FROM report_digest_recipients),
       (SELECT count(*) FROM report_digest_outbox_receipts),
       (SELECT count(*) FROM outbox_events WHERE topic='report.digest-ready')`).Scan(&digests, &recipients, &receipts, &events)
		if err != nil || digests != wantOccurrences || recipients != wantRecipients || receipts != wantOccurrences || events != wantOccurrences {
			t.Fatalf("digests/recipients/receipts/outbox = %d/%d/%d/%d, want %d/%d/%d/%d: %v", digests, recipients, receipts, events, wantOccurrences, wantRecipients, wantOccurrences, wantOccurrences, err)
		}
	}
	firstDigest, firstEvent, firstReceipt := readCommitted(firstDue, original)
	assertCounts(1, 2)
	assertFirstFrozen := func() {
		t.Helper()
		digest, event, receipt := readCommitted(firstDue, original)
		if digest != firstDigest || event != firstEvent || !receipt.Equal(firstReceipt) {
			t.Fatal("the earlier committed occurrence or its receipt changed")
		}
	}

	before := current()
	if !before.NextDueAt.After(firstDue) {
		t.Fatal("the first occurrence did not advance the schedule")
	}
	prepared, err := run(editDuringGeneration(before, kept))
	if prepared || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("old recipient grant was not rejected at enqueue: prepared=%t, err=%v", prepared, err)
	}
	if got := current().NextDueAt; !got.Equal(before.NextDueAt) {
		t.Fatalf("rejected enqueue advanced the occurrence to %s, want %s", got, before.NextDueAt)
	}
	assertCounts(1, 2)
	assertFirstFrozen()

	if prepared, err := run(fixedDigestGenerator{}); !prepared || err != nil {
		t.Fatalf("fresh lease did not prepare the same due occurrence: prepared=%t, err=%v", prepared, err)
	}
	readCommitted(before.NextDueAt, []string{kept.String()})
	assertCounts(2, 3)
	assertFirstFrozen()
}

type recipientLeaseGenerator func(context.Context, Inputs) (Document, error)

func (generate recipientLeaseGenerator) Generate(ctx context.Context, input Inputs) (Document, error) {
	return generate(ctx, input)
}
