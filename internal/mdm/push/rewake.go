package push

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Internal service bounds, independent of the command queue's attempts.
const (
	firstRewakeHours = 1
	maxRewakeHours   = 24
	rewakeBatch      = 128
)

type rewakeCandidate struct {
	dueAt time.Time
	id    uuid.UUID
}

// RewakeSweeper holds the discovery cursor for one maintenance runner. The
// zero value starts a pass. Coalescing across runners uses the enrolment lock
// and wake row, not the cursor.
type RewakeSweeper struct {
	Retries mdm.EnrolmentRetries
	mu      sync.Mutex
	after   rewakeCandidate
	through time.Time
}

// Sweep promotes a bounded page of due follow-ups into the ordinary dispatch
// queue. It does not push or write any device command or result.
func (s *RewakeSweeper) Sweep(ctx context.Context, pool *pgxpool.Pool) error {
	// Use the same clock that records APNs acceptance. App host skew cannot
	// turn a one-hour wait into an early push.
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT statement_timestamp()`).Scan(&now); err != nil {
		return err
	}
	return s.sweep(ctx, pool, now)
}

func (s *RewakeSweeper) sweep(ctx context.Context, pool *pgxpool.Pool, now time.Time) error {
	// A concurrent call on the same runner need not start a second page.
	if !s.mu.TryLock() {
		return nil
	}
	defer s.mu.Unlock()
	// Freeze the end of a pass so fresh due work cannot prevent wrapping
	// back to candidates that were locked or blocked earlier.
	if s.through.IsZero() {
		s.through = now
	}
	// Page the due index before doing any eligibility checks or trying any
	// locks. Blocked and locked rows count towards the same per-tick limit.
	var candidates []rewakeCandidate
	err := withRewakeIndexPage(ctx, pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT due_at,enrolment_id FROM mdm_push_rewakes
WHERE (due_at,enrolment_id)>($1,$2) AND due_at<=$3
ORDER BY due_at,enrolment_id LIMIT $4`, s.after.dueAt, s.after.id, s.through, rewakeBatch)
		if err != nil {
			return err
		}
		candidates, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (rewakeCandidate, error) {
			var candidate rewakeCandidate
			err := row.Scan(&candidate.dueAt, &candidate.id)
			return candidate, err
		})
		return err
	})
	if err != nil {
		return err
	}
	s.Retries.Advance(s.after.id == uuid.Nil)
	var deferred error
	for _, candidate := range candidates {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.after = candidate
		if !s.Retries.Ready(candidate.id) {
			continue
		}
		err := sweepRewake(ctx, pool, candidate, now)
		s.Retries.Record(candidate.id, err != nil)
		if err != nil {
			deferred = mdm.ErrTargetDeferred
		}
	}
	if len(candidates) < rewakeBatch {
		s.after, s.through = rewakeCandidate{}, time.Time{}
	}
	return deferred
}

func withRewakeIndexPage(ctx context.Context, pool *pgxpool.Pool, read func(pgx.Tx) error) error {
	return store.WithTx(ctx, pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		// A bitmap/heap scan plus top-N sort can read the entire due range
		// before returning even one page. Prefer the ordered due index in
		// this read-only transaction; leave the pool and other queries alone.
		if _, err := tx.Exec(ctx, `SELECT set_config('enable_bitmapscan','off',true),
set_config('enable_seqscan','off',true),set_config('enable_sort','off',true)`); err != nil {
			return err
		}
		return read(tx)
	})
}

func sweepRewake(ctx context.Context, pool *pgxpool.Pool, candidate rewakeCandidate, now time.Time) error {
	return store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var id uuid.UUID
		// Lock only this candidate, in the same order as poll and enqueue.
		// The paging query never walks past a lock to fill its result.
		err := tx.QueryRow(ctx, `SELECT e.id FROM mdm_enrolments e WHERE e.id=$1
AND NOT EXISTS (SELECT 1 FROM mdm_push_dispatch WHERE enrolment_id=e.id)
FOR NO KEY UPDATE OF e SKIP LOCKED`, candidate.id).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		// The pager's snapshot is not the authority to schedule. Check that
		// the same deadline is still current after taking the enrolment lock.
		var enabled bool
		var acceptedAt time.Time
		err = tx.QueryRow(ctx, `SELECT e.enabled AND NOT e.checked_out,r.accepted_at FROM mdm_push_rewakes r
JOIN mdm_enrolments e ON e.id=r.enrolment_id WHERE e.id=$1 AND r.due_at=$2
AND NOT EXISTS (SELECT 1 FROM mdm_push_dispatch WHERE enrolment_id=e.id)`, id, candidate.dueAt).Scan(&enabled, &acceptedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !enabled {
			return dropRewake(ctx, tx, id)
		}
		decision, err := command.ReadRewakeState(ctx, tx, id, acceptedAt, now)
		if err != nil {
			return err
		}
		switch decision.State {
		case command.RewakeReady:
			_, err = tx.Exec(ctx, `INSERT INTO mdm_push_dispatch(enrolment_id,due_at,rewake)
VALUES($1,clock_timestamp(),true) ON CONFLICT (enrolment_id) DO NOTHING`, id)
			return err
		case command.RewakeWaiting:
			return nil
		default:
			return dropRewake(ctx, tx, id)
		}
	})
}

func claimRewake(ctx context.Context, tx pgx.Tx, claim *dispatchClaim) (command.RewakeDecision, error) {
	var acceptedAt, now time.Time
	err := tx.QueryRow(ctx, `SELECT accepted_at,clock_timestamp(),delay_hours FROM mdm_push_rewakes WHERE enrolment_id=$1`, claim.enrolment.ID).Scan(&acceptedAt, &now, &claim.rewakeHours)
	if errors.Is(err, pgx.ErrNoRows) {
		return command.RewakeDecision{State: command.RewakeFinished}, nil
	}
	if err != nil {
		return command.RewakeDecision{}, err
	}
	return command.ReadRewakeState(ctx, tx, claim.enrolment.ID, acceptedAt, now)
}

func scheduleAfterAcceptance(ctx context.Context, tx pgx.Tx, claim dispatchClaim) error {
	hours := firstRewakeHours
	if claim.rewake {
		hours = min(claim.rewakeHours*2, maxRewakeHours)
	}
	_, err := tx.Exec(ctx, `WITH accepted AS (SELECT clock_timestamp() AS at)
INSERT INTO mdm_push_rewakes(enrolment_id,accepted_at,due_at,delay_hours)
SELECT $1,at,at+$2*interval '1 hour',$2 FROM accepted
ON CONFLICT (enrolment_id) DO UPDATE SET accepted_at=EXCLUDED.accepted_at,due_at=EXCLUDED.due_at,delay_hours=EXCLUDED.delay_hours`, claim.enrolment.ID, hours)
	return err
}

func dropRewake(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	_, err := tx.Exec(ctx, `DELETE FROM mdm_push_rewakes WHERE enrolment_id=$1`, id)
	return err
}
