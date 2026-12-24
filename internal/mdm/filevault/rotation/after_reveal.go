package rotation

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// Rotation after reveal (#340 AC3). While an Owner has turned on
// mdm.fileVault.rotateAfterReveal, the server queues RotateFileVaultKey for a
// Mac once the configured delay has passed since its current key was first
// revealed, through the same custody path as the on-demand Owner request: the
// same locks and preconditions, the same sealed placeholder and the same
// delivery-time materialiser. The rotation row has no user and the source
// 'after-reveal'; the audit fact is mdm.filevault.rotation-scheduled with the
// reason after-reveal and no user actor. The revealed key stays revealable
// until the Mac reports its new key. Like every producer here it is behind
// the FileVault escrow switch.

const afterRevealSweep = "after-reveal"

type revealedRequester struct {
	settings *runtimesettings.Store
	retry    time.Duration
}

// authorise has nothing to re-prove: the server acts on an Owner-set policy,
// and admit checks that policy with the device locked.
func (revealedRequester) authorise(context.Context, pgx.Tx) error { return nil }

// admit requires the policy to be on, the current key to have been first
// revealed at least the delay ago, and no rotation of the device, whatever its
// source, requested since that reveal inside the retry spacing: a failed
// attempt is retried once a spacing, not once a maintenance tick. The reveal
// stamp is written under the same custody lock request holds.
func (r revealedRequester) admit(ctx context.Context, tx pgx.Tx, _ filevault.Verdict, device string, now time.Time) error {
	policy, err := runtimesettings.ReadFileVaultRotationAfterReveal(ctx, r.settings, tx)
	if err != nil {
		return err
	}
	if !policy.Enabled {
		return ErrNotDue
	}
	var revealed pgtype.Timestamptz
	err = tx.QueryRow(ctx, `SELECT s.first_revealed_at FROM mdm_filevault_status s JOIN mdm_filevault_prk_escrow p ON p.id=s.current_escrow_id AND p.device_channel_id=s.device_channel_id AND p.state='current' WHERE s.device_channel_id=$1`, device).Scan(&revealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotDue
	}
	if err != nil {
		return err
	}
	if !revealed.Valid || now.Before(revealed.Time.Add(policy.Delay)) {
		return ErrNotDue
	}
	var recent bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_filevault_rotations WHERE device_channel_id=$1 AND requested_at>=$2 AND requested_at>$3)`, device, revealed.Time, now.Add(-r.retry)).Scan(&recent); err != nil {
		return err
	}
	if recent {
		return ErrNotDue
	}
	return nil
}

func (revealedRequester) record(ctx context.Context, tx pgx.Tx, row rotationRow) error {
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_filevault_rotations(id,device_channel_id,enrolment_id,from_escrow_id,from_prk_generation,reply_key_id,command_id,state,requested_by,requested_source,requested_at) VALUES($1,$2,$3,$4,$5,$6,$7,'queued',NULL,'after-reveal',$8)`, row.id, row.device, row.enrolment, row.fromEscrow, row.fromGeneration, row.replyKey, row.command, row.now); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO audit_events(event_type,subject_id,occurred_at,data) VALUES('mdm.filevault.rotation-scheduled',$1,$2,$3::jsonb)`, filevault.AuditSubject(row.device), row.now, fmt.Sprintf(`{"schemaVersion":1,"rotationId":%q,"fromGeneration":%d,"reason":"after-reveal"}`, row.id.String(), row.fromGeneration))
	return err
}

// afterRevealCandidates is a cheap superset of the due devices: a current
// escrowed key first revealed at least the delay ago, a persisted status a
// rotation may start from, an active device-channel enrolment, no open
// rotation, no rotation requested since the reveal inside the retry spacing,
// and not examined and refused since the reveal inside the retry spacing.
// Each candidate is decided again with the device locked.
const afterRevealCandidates = `SELECT st.device_channel_id
 FROM mdm_filevault_status st
 JOIN mdm_filevault_prk_escrow p ON p.id=st.current_escrow_id AND p.device_channel_id=st.device_channel_id AND p.state='current'
 WHERE st.first_revealed_at<=$1 AND NOT st.anomaly_open AND st.state IN ('escrowed_verified','stale')
  AND EXISTS(SELECT 1 FROM mdm_enrolments e WHERE e.device_channel_id=st.device_channel_id AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out)
  AND NOT EXISTS(SELECT 1 FROM mdm_filevault_rotations r WHERE r.device_channel_id=st.device_channel_id AND (r.state IN ('queued','in_flight','awaiting_confirmation','unknown_outcome') OR (r.requested_at>=st.first_revealed_at AND r.requested_at>$2)))
  AND NOT EXISTS(SELECT 1 FROM mdm_filevault_rotation_sweep_marks m WHERE m.device_channel_id=st.device_channel_id AND m.sweep='after-reveal' AND m.examined_at>$2 AND m.examined_at>=st.first_revealed_at)
 ORDER BY st.first_revealed_at,st.device_channel_id LIMIT $3`

// SweepAfterReveal is one maintenance pass of rotation after reveal. It does
// nothing while the escrow switch or the Owner's policy is off, and queues at
// most the limits file's sweep bound. One device's failure does not strand
// the others; a cancelled context stops the pass.
func SweepAfterReveal(ctx context.Context, pool *pgxpool.Pool, enabled bool) (int, error) {
	if !enabled {
		return 0, nil
	}
	if pool == nil {
		return 0, errors.New("FileVault rotation after reveal dependencies are unavailable")
	}
	settings := runtimesettings.NewStore(pool, runtimesettings.Shipped)
	policy, err := runtimesettings.ReadFileVaultRotationAfterReveal(ctx, settings, nil)
	if err != nil || !policy.Enabled {
		return 0, err
	}
	limits, err := scheduleLimits()
	if err != nil {
		return 0, err
	}
	retry := limits.Retry()
	now, err := databaseNow(ctx, pool)
	if err != nil {
		return 0, err
	}
	devices, err := candidates(ctx, pool, afterRevealCandidates, now.Add(-policy.Delay), now.Add(-retry), limits.SweepBound())
	if err != nil {
		return 0, err
	}
	queued := 0
	var failures error
	for _, device := range devices {
		_, err = request(ctx, pool, device, revealedRequester{settings: settings, retry: retry})
		switch {
		case err == nil:
			queued++
		case errors.Is(err, ErrNotDue), errors.Is(err, ErrConflict), errors.Is(err, ErrIneligible), errors.Is(err, ErrNotFound):
			// Not rotatable now; not examined again inside the retry spacing.
			if err = mark(ctx, pool, device, afterRevealSweep); err != nil {
				failures = errors.Join(failures, err)
			}
		default:
			// An unclassified per-device fault is returned but yields its
			// place in the bounded page, like a refusal.
			failures = errors.Join(failures, err)
			if ctx.Err() != nil {
				return queued, failures
			}
			if markErr := mark(ctx, pool, device, afterRevealSweep); markErr != nil {
				failures = errors.Join(failures, markErr)
			}
		}
	}
	return queued, failures
}
