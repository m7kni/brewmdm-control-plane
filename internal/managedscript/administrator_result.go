package managedscript

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// acceptAdministrator commits a run that started inside a signed permit. A later
// policy, revision, withdrawal or expiry stops delivery, not the record of a run
// that has already happened. The attempt is both the exact receipt and the
// once-only marker. Never write a legacy issuance to make a v11 report fit the
// older run or retry paths.
func acceptAdministrator(ctx context.Context, tx pgx.Tx, session deviceauthority.Session, run parsedResult, raw []byte) (Result, error) {
	permit, err := loadScriptPermit(ctx, tx, session, run)
	if err != nil {
		return Result{}, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return Result{}, ErrUnavailable
	}
	if !now.Before(session.IdleExpiresAt) || !now.Before(session.AbsoluteExpiry) {
		return Result{}, ErrUnauthorized
	}
	entry, ok := permit.authenticatedEntry(run)
	if !ok || entry.Purpose != protocol.ManagedScriptV1PurposeAdmin || entry.Attribute != nil {
		return Result{}, ErrInvalid
	}
	var interval uint64
	if entry.Schedule.IntervalSeconds != nil {
		interval = *entry.Schedule.IntervalSeconds
	}
	// The expiry and revision were checked against the authenticated bundle.
	if interval != permit.interval {
		return Result{}, ErrInvalid
	}
	for _, stream := range []*protocol.ManagedScriptStreamV1{run.stdout, run.stderr} {
		if stream != nil && uint64(len(stream.MaskedText)) > entry.RunLimits.OutputBytesPerStream {
			return Result{}, ErrInvalid
		}
	}
	if err := lockScript(ctx, tx, permit.source); err != nil {
		return Result{}, err
	}
	if entry.Trigger != TriggerAssignment {
		// A withdrawal or archival closes a request that the Mac may already have
		// run. The attempt needs it open, so open it for this transaction only.
		// The row lock also orders this against a withdrawal in progress.
		tag, err := tx.Exec(ctx, `UPDATE managed_script_run_requests SET completed_at=NULL,closed_reason=NULL WHERE id=$1 AND device_id=$2`, run.script, run.device)
		if err != nil {
			return Result{}, ErrUnavailable
		}
		if tag.RowsAffected() != 1 {
			return Result{}, ErrInvalid
		}
	}
	result, err := recordAttempt(ctx, tx, run, raw, now)
	if err != nil {
		return Result{}, err
	}
	if entry.Trigger != TriggerAssignment {
		// Close it again, so that no later policy can carry it.
		if _, err := tx.Exec(ctx, `UPDATE managed_script_run_requests SET completed_at=$2,closed_reason='answered' WHERE id=$1 AND completed_at IS NULL`, run.script, now); err != nil {
			return Result{}, ErrUnavailable
		}
	}
	if run.exit == nil || *run.exit != 0 {
		if err := queueRetry(ctx, tx, run.device, permit.source, run.scriptRevision, entry.Trigger, now); err != nil {
			return Result{}, err
		}
	}
	return result, nil
}
