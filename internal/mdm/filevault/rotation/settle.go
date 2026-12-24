package rotation

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// unanswerable selects queued or in-flight rotations whose command can no
// longer be answered: its queue entry was removed (Authenticate clears the
// queue) or left queued/in_flight without the result path settling the
// rotation (expiry park, secret-unavailable park, Lost Mode park).
// A requester closure ends delivery only. Keep the rotation and its reply
// key bound until the normal deadline, including across another request.
const unanswerable = `SELECT r.id,r.device_channel_id,r.state,r.from_prk_generation,q.id,q.state,q.park_reason,
 COALESCE(q.closed_reason='requester-ended' AND q.attempts>0,false) AS awaiting_device
FROM mdm_filevault_rotations r
LEFT JOIN mdm_enrolment_queue q ON q.command_id=r.command_id
LEFT JOIN mdm_commands c ON c.id=r.command_id
WHERE r.state IN ('queued','in_flight') AND (q.id IS NULL OR q.state NOT IN ('queued','in_flight'))
 AND NOT (q.closed_reason IS NOT DISTINCT FROM 'requester-ended' AND q.attempts>0 AND c.expires_at>clock_timestamp())`

type stranded struct {
	id, queue      uuid.UUID
	device         string
	state          string
	fromGeneration int64
	queueState     string
	parkReason     string
	awaitingDevice bool
}

// outcome maps a stranded rotation to its r2.1 section 5.3 row:
//
//   - "TTL expiry or park | as Error with failure=expired": every park
//     (expiry, secret unavailable, Lost Mode, retirement) fails the rotation
//     with failure expired, queued or in flight alike. The old record stays
//     current and the status returns to its prior state.
//   - "Error / format error | rotation failed": a device refusal the result
//     path did not settle fails it with command_failed.
//   - "Ack without a usable EncryptedNewRecoveryKey | rotation
//     unknown_outcome": an acknowledgement ingestion did not consume.
//   - Re-enrolment cleared the queue: enrolment_changed. In flight it is an
//     unknown outcome, as the table's status requires; queued it never reached
//     the device and fails.
func (s stranded) outcome() (state, failure string) {
	switch {
	case s.awaitingDevice:
		// No reply by the deadline. Require fresh device evidence before
		// relying on either key, as for a lost in-flight rotation.
		return "unknown_outcome", "unknown_outcome"
	case s.queue == uuid.Nil:
		if s.state == "in_flight" {
			return "unknown_outcome", "enrolment_changed"
		}
		return "failed", "enrolment_changed"
	case s.queueState == "parked":
		return "failed", "expired"
	case s.state == "in_flight" && s.queueState == "acknowledged":
		return "unknown_outcome", "unknown_outcome"
	}
	return "failed", "command_failed"
}

func scanStranded(rows pgx.Rows) ([]stranded, error) {
	defer rows.Close()
	var out []stranded
	for rows.Next() {
		var s stranded
		var queue pgtype.UUID
		var queueState, parkReason *string
		if err := rows.Scan(&s.id, &s.device, &s.state, &s.fromGeneration, &queue, &queueState, &parkReason, &s.awaitingDevice); err != nil {
			return nil, err
		}
		if queue.Valid {
			s.queue = uuid.UUID(queue.Bytes)
		}
		if queueState != nil {
			s.queueState = *queueState
		}
		if parkReason != nil {
			s.parkReason = *parkReason
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// settleDevice settles every stranded rotation of one device. The caller holds
// the device's filevault-prk lock.
func settleDevice(ctx context.Context, tx pgx.Tx, device string, now time.Time) error {
	rows, err := tx.Query(ctx, unanswerable+` AND r.device_channel_id=$1 FOR UPDATE OF r`, device)
	if err != nil {
		return err
	}
	found, err := scanStranded(rows)
	if err != nil {
		return err
	}
	for _, s := range found {
		state, failure := s.outcome()
		if err = closeRotation(ctx, tx, s.device, s.id, s.fromGeneration, state, failure, now); err != nil {
			return err
		}
	}
	return nil
}

// Sweep settles stranded rotations fleet-wide, one device per transaction. It
// opens no key material and runs whether or not the escrow switch is on, so a
// rotation queued before the switch was turned off still resolves.
func Sweep(ctx context.Context, pool *pgxpool.Pool, limit int) (int, error) {
	if pool == nil || limit <= 0 || limit > 256 {
		return 0, errors.New("invalid FileVault rotation sweep bound")
	}
	rows, err := pool.Query(ctx, `SELECT DISTINCT device_channel_id FROM (`+unanswerable+`) stranded ORDER BY device_channel_id LIMIT $1`, limit)
	if err != nil {
		return 0, err
	}
	var devices []string
	for rows.Next() {
		var device string
		if err = rows.Scan(&device); err != nil {
			break
		}
		devices = append(devices, device)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return 0, err
	}
	// One device's failure must not strand the others; a cancelled context
	// stops the sweep.
	settled := 0
	var failures error
	for _, device := range devices {
		if err = settleOne(ctx, pool, device); err != nil {
			failures = errors.Join(failures, err)
			if ctx.Err() != nil {
				return settled, failures
			}
			continue
		}
		settled++
	}
	return settled, mdm.TargetFailures(failures)
}

// settleOne stamps outcomes with database time, the clock mdm_commands.created_at
// uses, so a later SecurityInfo is always ordered after an unknown outcome.
func settleOne(ctx context.Context, pool *pgxpool.Pool, device string) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "filevault-prk:"+device); err != nil {
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if err = settleDevice(ctx, tx, device, now); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
