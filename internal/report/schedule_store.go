package report

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// scheduleLease bounds how long a failed attempt holds its occurrence.
const scheduleLease = 5 * time.Minute

// PostgreSQLScheduleStore owns due selection only. The integration worker
// supplies its protocol-derived batch limit and dispatch adapter.
type PostgreSQLScheduleStore struct{ pool *pgxpool.Pool }

func NewPostgreSQLScheduleStore(pool *pgxpool.Pool) *PostgreSQLScheduleStore {
	return &PostgreSQLScheduleStore{pool: pool}
}
func (store *PostgreSQLScheduleStore) NextDue(ctx context.Context, now time.Time) (DueSchedule, bool, error) {
	if store == nil || store.pool == nil || now.IsZero() {
		return DueSchedule{}, false, ErrInvalidInput
	}
	var id string
	var cadence, window, generation int64
	var due time.Time
	err := store.pool.QueryRow(ctx, `WITH candidate AS (
 SELECT id FROM report_schedules
 WHERE deleted_at IS NULL AND next_due_at <= $1
   AND (lease_until IS NULL OR lease_until <= $1)
 ORDER BY next_due_at, id FOR UPDATE SKIP LOCKED LIMIT 1
) UPDATE report_schedules schedule
SET lease_generation=schedule.lease_generation+1,
    lease_until=$1 + make_interval(secs => $2)
FROM candidate WHERE schedule.id=candidate.id
RETURNING schedule.id::text, schedule.cadence_seconds, schedule.window_seconds,
          schedule.next_due_at, schedule.lease_generation`, now.UTC(), scheduleLease.Seconds()).Scan(&id, &cadence, &window, &due, &generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return DueSchedule{}, false, nil
	}
	if err != nil || cadence <= 0 || window <= 0 || generation < 1 {
		return DueSchedule{}, false, ErrUnavailable
	}
	types, recipients, err := store.scheduleMembers(ctx, id)
	if err != nil {
		return DueSchedule{}, false, err
	}
	return DueSchedule{Schedule: Schedule{ID: id, Types: types, Cadence: time.Duration(cadence) * time.Second, Window: Window{Start: due.Add(-time.Duration(window) * time.Second).UTC(), End: due.UTC()}, RecipientEmailIdentityIDs: recipients}, DueAt: due.UTC(), LeaseGeneration: generation}, true, nil
}
func (store *PostgreSQLScheduleStore) scheduleMembers(ctx context.Context, id string) ([]Type, []string, error) {
	return scheduleMembers(ctx, store.pool, id)
}

func (store *PostgreSQLScheduleStore) scheduleMembersTx(ctx context.Context, tx pgx.Tx, id string) ([]Type, []string, error) {
	if tx == nil {
		return nil, nil, ErrInvalidInput
	}
	return scheduleMembers(ctx, tx, id)
}

type scheduleMemberQuerier interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func scheduleMembers(ctx context.Context, querier scheduleMemberQuerier, id string) ([]Type, []string, error) {
	typeRows, err := querier.Query(ctx, `SELECT report_type FROM report_schedule_types WHERE schedule_id=$1::uuid ORDER BY report_type`, id)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	defer typeRows.Close()
	var types []Type
	for typeRows.Next() {
		var value string
		if err := typeRows.Scan(&value); err != nil {
			return nil, nil, ErrUnavailable
		}
		types = append(types, Type(value))
	}
	if typeRows.Err() != nil {
		return nil, nil, ErrUnavailable
	}
	recipientRows, err := querier.Query(ctx, `SELECT email_identity_id::text FROM report_schedule_recipients WHERE schedule_id=$1::uuid ORDER BY email_identity_id`, id)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	defer recipientRows.Close()
	var recipients []string
	for recipientRows.Next() {
		var value string
		if err := recipientRows.Scan(&value); err != nil {
			return nil, nil, ErrUnavailable
		}
		recipients = append(recipients, value)
	}
	if recipientRows.Err() != nil {
		return nil, nil, ErrUnavailable
	}
	return types, recipients, nil
}
func (store *PostgreSQLScheduleStore) MarkEnqueued(ctx context.Context, tx pgx.Tx, scheduleID string, dueAt time.Time, generation int64) error {
	if tx == nil || scheduleID == "" || dueAt.IsZero() || generation < 1 {
		return ErrInvalidInput
	}
	var stored storedTiming
	err := tx.QueryRow(ctx, `SELECT `+scheduleTimingColumns+` FROM report_schedules
WHERE id = $1::uuid AND next_due_at = $2 AND lease_generation = $3
  AND lease_until > clock_timestamp() AND deleted_at IS NULL FOR NO KEY UPDATE`, scheduleID, dueAt.UTC(), generation).Scan(stored.targets()...)
	if errors.Is(err, pgx.ErrNoRows) {
		return errors.New("report schedule due state changed")
	}
	if err != nil {
		return ErrUnavailable
	}
	timing, ok := stored.timing()
	if !ok {
		return ErrUnavailable
	}
	next, err := NextOccurrence(timing, dueAt)
	if err != nil {
		return ErrUnavailable
	}
	command, err := tx.Exec(ctx, `UPDATE report_schedules
SET next_due_at = $4, updated_at = clock_timestamp(), lease_until = NULL
WHERE id = $1::uuid AND next_due_at = $2 AND lease_generation = $3
  AND lease_until > clock_timestamp() AND deleted_at IS NULL`, scheduleID, dueAt.UTC(), generation, next)
	if err != nil {
		return ErrUnavailable
	}
	if command.RowsAffected() != 1 {
		return errors.New("report schedule due state changed")
	}
	return nil
}

var _ ScheduleStore = (*PostgreSQLScheduleStore)(nil)
