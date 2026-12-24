package adesync

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ScheduleRunner is driven by the existing MDM maintenance tick. It has no
// timer, cursor, transport, credential selector or retry loop of its own.
// The minimum cadence exceeds SyncWithSummary's whole-operation deadline: a
// durable per-server admission therefore cannot overlap a later admission.
// A lost process consumes its admission; health retains the unfinished run.
// The next ordinary admission can recover using SyncWithSummary.
// Manual/post-assignment syncs keep the store's existing per-server write fence.
type ScheduleRunner struct {
	pool      *pgxpool.Pool
	publisher interface {
		PublishInTx(context.Context, pgx.Tx, notification.EventType, string) error
	}
	now func(context.Context, pgx.Tx) (time.Time, error)
}

func NewScheduleRunner(pool *pgxpool.Pool, publisher interface {
	PublishInTx(context.Context, pgx.Tx, notification.EventType, string) error
}) (*ScheduleRunner, error) {
	if pool == nil || publisher == nil {
		return nil, ErrInvalid
	}
	return &ScheduleRunner{pool: pool, publisher: publisher, now: store.DatabaseNow}, nil
}

// RunDue receives an already authenticated configured-server binding and
// runs on the shipped cadence. It does not select token coordinates.
func (r *ScheduleRunner) RunDue(ctx context.Context, b Binding, run func(context.Context) (SyncSummary, error)) (bool, error) {
	cadence, err := adminapi.ADESyncCadenceV1()
	if err != nil {
		return false, ErrInvalid
	}
	return r.RunDueAtCadence(ctx, b, cadence, run)
}

// RunDueAtCadence uses the effective console interval, measured from the
// last admission. Binding authenticates identity, not enrolment authority.
func (r *ScheduleRunner) RunDueAtCadence(ctx context.Context, b Binding, cadence time.Duration, run func(context.Context) (SyncSummary, error)) (bool, error) {
	limits, err := adminapi.ADESyncLimitsV1()
	if r == nil || !validBinding(b) || run == nil || err != nil || cadence <= operationTimeout ||
		cadence%time.Second != 0 || cadence/time.Second < time.Duration(limits.MinimumCadenceSeconds) || cadence/time.Second > time.Duration(limits.MaximumCadenceSeconds) {
		return false, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return false, ErrUnavailable
	}
	defer rollback(tx)
	now, err := r.now(ctx, tx)
	if err != nil {
		return false, ErrUnavailable
	}
	// Recalculate an outstanding appointment even if an older binary wrote
	// it. Leave admissions returned on shutdown (due at started_at) alone.
	changed, err := tx.Exec(ctx, `UPDATE mdm_ade_sync_schedule s SET next_due_at=r.started_at+make_interval(secs => $2)
 FROM mdm_ade_scheduled_syncs r WHERE s.server_id=$1 AND s.run_id=r.id
 AND s.next_due_at>r.started_at AND s.next_due_at<>r.started_at+make_interval(secs => $2)`, b.ServerID, cadence.Seconds())
	if err != nil {
		return false, ErrUnavailable
	}
	var due time.Time
	err = tx.QueryRow(ctx, `SELECT next_due_at FROM mdm_ade_sync_schedule WHERE server_id=$1`, b.ServerID).Scan(&due)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, ErrUnavailable
	}
	if err == nil && due.After(now) {
		if changed.RowsAffected() != 0 && tx.Commit(ctx) != nil {
			return false, ErrUnavailable
		}
		return false, nil
	}
	id := uuid.New()
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_scheduled_syncs(id,server_id,started_at) VALUES($1,$2,$3)`, id, b.ServerID, now); err != nil {
		return false, ErrUnavailable
	}
	result, err := tx.Exec(ctx, `INSERT INTO mdm_ade_sync_schedule(server_id,next_due_at,run_id) VALUES($1,$2,$3)
 ON CONFLICT(server_id) DO UPDATE SET next_due_at=EXCLUDED.next_due_at,run_id=EXCLUDED.run_id
 WHERE mdm_ade_sync_schedule.next_due_at <= $4`, b.ServerID, now.Add(cadence), id, now)
	if err != nil {
		return false, ErrUnavailable
	}
	if result.RowsAffected() != 1 {
		return false, nil
	}
	if tx.Commit(ctx) != nil {
		return false, ErrUnavailable
	}
	// No transaction/connection is retained across credential/provider work.
	_, runErr := run(ctx)
	finishCtx, finishCancel := context.WithTimeout(context.WithoutCancel(ctx), operationTimeout)
	defer finishCancel()
	if runErr != nil && Cancelled(ctx) {
		// Shutdown is not a sync failure: no outcome, alarm or email. The run
		// stays unfinished. The admission is returned so the next tick runs,
		// at most once in a row: a restart loop keeps the ordinary due time.
		if err = r.release(finishCtx, id, b.ServerID, now); err != nil {
			return true, err
		}
		return true, context.Canceled
	}
	if err = r.finish(finishCtx, id, runErr == nil); err != nil {
		return true, err
	}
	if runErr != nil {
		return true, ErrUnavailable
	}
	return true, nil
}

// Cancelled reports a caller cancellation (process shutdown, operator
// interrupt). A run's own deadline is a failure and still alarms.
func Cancelled(ctx context.Context) bool {
	return errors.Is(ctx.Err(), context.Canceled)
}

// release hands a cancelled admission back only when the server's previous
// admission finished. When that one was also left unfinished (cancelled or
// lost), the ordinary due time stands, so restarts cannot multiply
// provider calls; health then reports the unfinished run once it is due.
func (r *ScheduleRunner) release(ctx context.Context, id uuid.UUID, serverID string, claimedAt time.Time) error {
	return store.WithTx(ctx, r.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var owned, previousUnfinished bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_sync_schedule WHERE server_id=$1 AND run_id=$2 FOR UPDATE),
 COALESCE((SELECT completed_at IS NULL FROM mdm_ade_scheduled_syncs WHERE server_id=$1 AND id<>$2 AND started_at<=$3 ORDER BY started_at DESC LIMIT 1),false)`, serverID, id, claimedAt).Scan(&owned, &previousUnfinished)
		if err != nil || !owned {
			return ErrUnavailable
		}
		if previousUnfinished {
			return nil
		}
		result, err := tx.Exec(ctx, `UPDATE mdm_ade_sync_schedule SET next_due_at=$3 WHERE server_id=$1 AND run_id=$2`, serverID, id, claimedAt)
		if err != nil || result.RowsAffected() != 1 {
			return ErrUnavailable
		}
		return nil
	})
}

func (r *ScheduleRunner) finish(ctx context.Context, id uuid.UUID, succeeded bool) error {
	err := store.WithTx(ctx, r.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		result, err := tx.Exec(ctx, `UPDATE mdm_ade_scheduled_syncs SET completed_at=GREATEST(clock_timestamp(),started_at),succeeded=$2 WHERE id=$1 AND completed_at IS NULL`, id, succeeded)
		if err != nil {
			return err
		}
		if result.RowsAffected() != 1 {
			return ErrUnavailable
		}
		if !succeeded {
			return r.publisher.PublishInTx(ctx, tx, notification.MDMADEDeviceSyncFailed, id.String())
		}
		return nil
	})
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// ReportFailure records a bounded alarm source and publishes its opaque ID in
// one transaction. Raw errors, token coordinates, serials and cursors never
// enter notification metadata. This is not an assignment failure or retry.
func (r *ScheduleRunner) ReportFailure(ctx context.Context, b Binding) error {
	if r == nil || !validBinding(b) {
		return ErrInvalid
	}
	id := uuid.New()
	err := store.WithTx(ctx, r.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `WITH now AS MATERIALIZED (SELECT clock_timestamp() AS at) INSERT INTO mdm_ade_scheduled_syncs(id,server_id,started_at,completed_at,succeeded) SELECT $1,$2,at,at,false FROM now`, id, b.ServerID); err != nil {
			return err
		}
		return r.publisher.PublishInTx(ctx, tx, notification.MDMADEDeviceSyncFailed, id.String())
	})
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// WithFailureReporter is composed before serving operator commands. Scheduled
// runs publish through their own atomic completion instead, never twice.
func (s *Service) WithFailureReporter(reporter *ScheduleRunner) *Service {
	s.failureReporter = reporter
	return s
}
