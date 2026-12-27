package report

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// digestGenerationLimit is a single cooperative budget for all documents in
// a scheduled run. It leaves time in the lease to settle the occurrence.
const digestGenerationLimit = time.Minute

// DueWorker is invoked by the existing leased-worker composition. It neither
// owns a timer nor sends email: successful generation becomes one outbox intent
// in the same transaction that advances the durable schedule.
type DueWorker struct {
	Pool      *pgxpool.Pool
	Schedules ScheduleStore
	Generator Generator
	Outbox    DigestOutboxWriter
}

func (worker DueWorker) RunNextDue(ctx context.Context, now time.Time) (bool, error) {
	if worker.Pool == nil || worker.Schedules == nil || worker.Generator == nil || worker.Outbox == nil || now.IsZero() {
		return false, ErrInvalidInput
	}
	item, ok, err := worker.Schedules.NextDue(ctx, now.UTC())
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	generation, stop := context.WithTimeout(ctx, digestGenerationLimit)
	defer stop()
	deadline, _ := generation.Deadline()
	docs := make([]Document, 0, len(item.Schedule.Types))
	for _, kind := range item.Schedule.Types {
		input := Inputs{Type: kind, Window: item.Schedule.Window, GeneratedAt: now.UTC()}
		if kind == TitlePatch {
			if !canonicalid.Valid(item.Schedule.TitleID) {
				return false, ErrInvalidInput
			}
			input.TitleID = item.Schedule.TitleID
		}
		doc, err := worker.Generator.Generate(generation, input)
		if deadlineErr := generation.Err(); deadlineErr != nil {
			return false, deadlineErr
		}
		// The deadline timer may not have delivered cancellation yet.
		if !time.Now().Before(deadline) {
			return false, context.DeadlineExceeded
		}
		if err != nil {
			return false, err
		}
		docs = append(docs, doc)
	}
	stop()
	err = storepkg.WithTx(ctx, worker.Pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		intent := DigestIntent{ScheduleID: item.Schedule.ID, DueAt: item.DueAt, Documents: docs, RecipientEmailIdentityIDs: append([]string(nil), item.Schedule.RecipientEmailIdentityIDs...)}
		if err := worker.Outbox.EnqueueReportDigest(ctx, tx, intent); err != nil {
			return err
		}
		return worker.Schedules.MarkEnqueued(ctx, tx, item.Schedule.ID, item.DueAt, item.LeaseGeneration)
	})
	if err != nil {
		return false, errors.Join(ErrUnavailable, err)
	}
	return true, nil
}
