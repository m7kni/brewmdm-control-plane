package command

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrCancelForbidden = errors.New("MDM command cancellation is not authorised")
	ErrNotPending      = errors.New("no matching pending MDM command")
)

// Cancellation withdraws existing deliveries. It never reads a command body
// or queues replacement work.
type Cancellation struct {
	pool  *pgxpool.Pool
	audit audit.Appender
}

func NewCancellation(pool *pgxpool.Pool, appender audit.Appender) *Cancellation {
	return &Cancellation{pool: pool, audit: appender}
}

// PendingCancellationSQL restricts queue alias q to unoffered or deferred
// entries. Callers must hold the target scope and check command expiry. A
// stored NotNow from an earlier offer does not reopen an in-flight command.
const PendingCancellationSQL = `q.state='queued'
  AND ((q.attempts=0 AND q.sent_at IS NULL) OR EXISTS (
      SELECT 1 FROM mdm_command_results r WHERE r.queue_id=q.id AND r.status='NotNow'))`

const cancelPendingMDMCommands = `UPDATE mdm_enrolment_queue q
SET state='cancelled', updated_at=$3
FROM mdm_commands c
WHERE c.id=q.command_id AND q.enrolment_id=$1 AND (NULLIF($2::text,'') IS NULL OR c.command_uuid=$2)
  AND c.expires_at > $3 AND ` + PendingCancellationSQL + `
RETURNING q.id, q.attempts > 0`

// Cancel withdraws one pending CommandUUID. CancelAll withdraws the current
// pending set for one enrolment, not previously offered or terminal commands.
func (c *Cancellation) Cancel(ctx context.Context, session auth.Session, enrolment, commandUUID uuid.UUID) (int, error) {
	if commandUUID == uuid.Nil {
		return 0, ErrInvalidCommand
	}
	return c.cancel(ctx, session, enrolment, commandUUID.String())
}

func (c *Cancellation) CancelAll(ctx context.Context, session auth.Session, enrolment uuid.UUID) (int, error) {
	return c.cancel(ctx, session, enrolment, "")
}

func (c *Cancellation) cancel(ctx context.Context, session auth.Session, enrolment uuid.UUID, commandUUID string) (int, error) {
	if c == nil || c.pool == nil || c.audit == nil || enrolment == uuid.Nil {
		return 0, ErrInvalidCommand
	}
	actor, sid, err := auth.OperationIdentity(session)
	if err != nil {
		return 0, ErrCancelForbidden
	}
	tx, err := c.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	requireAuthority := func() error {
		var err error
		if session.AgentGrant != nil {
			err = auth.RequireAgentGrant(ctx, tx, session, authz.MDMCommandsCancel, true)
		} else {
			now, clockErr := store.DatabaseNow(ctx, tx)
			if clockErr != nil {
				return clockErr
			}
			err = auth.RequireTargetedSessionCapability(ctx, tx, actor, sid, now, authz.MDMCommandsCancel, false, devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment})
		}
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrCancelForbidden
		}
		return err
	}
	if err := requireAuthority(); err != nil {
		return 0, err
	}
	// Use the same target lock order as the delivery poll. Its committed claim
	// wins if it holds this scope first. If cancellation wins, the poll sees
	// the new state before selecting or opening a sealed body.
	_, scopeErr := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
	if scopeErr != nil {
		if !errors.Is(scopeErr, pgx.ErrNoRows) {
			return 0, scopeErr
		}
		if err := requireAuthority(); err != nil {
			return 0, err
		}
		return 0, ErrNotPending
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return 0, err
	}
	rows, err := tx.Query(ctx, cancelPendingMDMCommands, enrolment, commandUUID, now)
	if err != nil {
		return 0, err
	}
	type cancelledCommand struct {
		ID       uuid.UUID
		Deferred bool
	}
	cancelled, err := pgx.CollectRows(rows, pgx.RowToStructByPos[cancelledCommand])
	if err != nil {
		return 0, err
	}
	if err := requireAuthority(); err != nil {
		return 0, err
	}
	if commandUUID != "" && len(cancelled) == 0 {
		return 0, ErrNotPending
	}
	if commandUUID != "" && cancelled[0].Deferred {
		if err := wakeUncoveredSuccessor(ctx, tx, enrolment, now); err != nil {
			return 0, err
		}
	}
	for _, item := range cancelled {
		entry, err := audit.NewMDMCommandCancelled(actor, enrolment, item.ID, now)
		if err != nil {
			return 0, err
		}
		if err := c.audit.Append(ctx, tx, entry); err != nil {
			return 0, err
		}
	}
	if len(cancelled) > 0 {
		if err := requireAuthority(); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return len(cancelled), nil
}
