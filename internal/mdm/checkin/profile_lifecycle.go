package checkin

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// A confirmed CheckOut ends the installed effect and withdraws live
// profile-route declarations, without dropping the standing intent. Leave the
// receipt, actions and predecessor evidence alone. Authenticate owns clearing
// the old delivery queue; an admitted TokenUpdate then wakes the composer to
// select current claims for this same record.
func invalidateCheckedOutLayerEffects(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID) error {
	return declarative.ConfirmLayerProfilesAbsentAfterCheckOutTx(ctx, tx, scope, enrolment)
}

func invalidateCheckedOutLayerEffectsForChannel(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, deviceChannelID string) error {
	var enrolment uuid.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE device_channel_id=$1 AND user_channel_id IS NULL AND enrolment_type='device' AND checked_out AND NOT enabled`, deviceChannelID).Scan(&enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return declarative.InvalidateCheckedOutLayerProfilesTx(ctx, tx, scope, enrolment)
}

// eraseAcknowledgedForChannel reports whether the device acknowledged an
// EraseDevice in the generation that is ending. Authenticate clears that queue,
// so it reads this first.
func eraseAcknowledgedForChannel(ctx context.Context, tx pgx.Tx, deviceChannelID string) (bool, error) {
	var erased bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolment_queue queue
JOIN mdm_commands command ON command.id=queue.command_id AND command.request_type='EraseDevice'
JOIN mdm_enrolments enrolment ON enrolment.id=queue.enrolment_id
WHERE enrolment.device_channel_id=$1 AND enrolment.user_channel_id IS NULL AND queue.state='acknowledged')`, deviceChannelID).Scan(&erased)
	return erased, err
}

// releaseWithdrawalResultsForChannel drops the links from withdrawal actions to
// the command results that Authenticate is about to clear with the queue. A
// result from an earlier generation proves nothing about the next one, and the
// links would refuse the clear. The clear also takes the command that an
// unfinished withdrawal waits for, so the withdrawal starts its checks again.
func releaseWithdrawalResultsForChannel(ctx context.Context, tx pgx.Tx, deviceChannelID string) error {
	_, err := tx.Exec(ctx, `UPDATE mdm_profile_route_actions action SET pre_observation_result_id=NULL,probe_result_id=NULL,updated_at=clock_timestamp()
FROM mdm_profile_assignments assignment JOIN mdm_enrolments enrolment ON enrolment.id=assignment.enrolment_id
WHERE action.assignment_id=assignment.id AND enrolment.device_channel_id=$1
AND (action.pre_observation_result_id IS NOT NULL OR action.probe_result_id IS NOT NULL)`, deviceChannelID)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_profile_route_actions action SET state='pending',retry_count=0,retry_after=NULL,manual_retry_from_position=NULL,updated_at=clock_timestamp()
FROM mdm_profile_assignments assignment JOIN mdm_enrolments enrolment ON enrolment.id=assignment.enrolment_id
WHERE action.assignment_id=assignment.id AND action.generation=assignment.generation AND enrolment.device_channel_id=$1
AND action.action IN('withdrawal_observation','withdrawal_sync','withdrawal_probe') AND action.state<>'acknowledged'`, deviceChannelID)
	return err
}

// forgetErasedEffectsForChannel runs after the queue is cleared.
func forgetErasedEffectsForChannel(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, deviceChannelID string) error {
	var enrolment uuid.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE device_channel_id=$1 AND user_channel_id IS NULL AND enrolment_type='device'`, deviceChannelID).Scan(&enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	_, _, err = declarative.ForgetErasedEffectsTx(ctx, tx, scope, enrolment)
	return err
}

// restoreErasedEnrolment runs for the TokenUpdate of an ADE device that waits
// in Setup Assistant. It covers an erase the server did not order. The hold's
// state is recorded first, because it is the evidence, and the release is
// decided afterwards, so an effect from before the erase cannot settle it.
func restoreErasedEnrolment(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID, at time.Time) error {
	if err := mdmboundary.RecordSetupAssistantState(ctx, tx, enrolment, true, at); err != nil {
		return err
	}
	_, err := declarative.RestoreAfterEraseTx(ctx, tx, scope, enrolment)
	return err
}

func wakeStandingLayerAssignments(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) error {
	_, err := tx.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id)
SELECT 'enrolment',e.id FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
WHERE e.id=$1 AND e.enrolment_type='device' AND e.user_channel_id IS NULL
AND e.enabled AND NOT e.checked_out AND e.token_update_tally=1 AND d.authentication_generation IS NOT NULL
AND EXISTS(SELECT 1 FROM mdm_layer_device_state head WHERE head.enrolment_id=e.id)`, enrolment)
	return err
}

// A confirmed CheckOut removed every declaration from the device, so its next
// lineage owes one synchronisation. Authenticate records that debt for the new
// authentication generation before it clears checked_out, and a retried
// Authenticate before the first TokenUpdate carries it forward. The nil queue
// ID means no command has been sent for this generation yet. A renewal in
// place (no CheckOut) owes nothing: the device kept its declarations.
func oweDeclarativeSyncAfterCheckOut(ctx context.Context, tx pgx.Tx, deviceChannelID string, generation pgtype.UUID) error {
	_, err := tx.Exec(ctx, `INSERT INTO mdm_automatic_declarative_syncs(enrolment_id,authentication_generation,queue_id,declarations_token)
SELECT e.id,$2,$3,m.declarations_token FROM mdm_enrolments e
JOIN mdm_enrolment_declarative_state ddm ON ddm.enrolment_id=e.id
JOIN mdm_enrolment_declaration_manifests m ON m.enrolment_id=e.id
LEFT JOIN mdm_automatic_declarative_syncs owed ON owed.enrolment_id=e.id
WHERE e.device_channel_id=$1 AND e.user_channel_id IS NULL
AND (e.checked_out OR (NOT e.enabled AND owed.queue_id=$3 AND NOT owed.observed))
ON CONFLICT (enrolment_id) DO UPDATE SET authentication_generation=EXCLUDED.authentication_generation,
queue_id=EXCLUDED.queue_id,declarations_token=EXCLUDED.declarations_token,observed=false`, deviceChannelID, generation, uuid.Nil)
	return err
}

// The activating TokenUpdate wakes standing work for the same record. A
// declarative synchronisation is queued only when the current generation owes
// one; otherwise this does nothing.
func wakeOwedDeclarativeSync(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) error {
	return declarative.QueueOwedSyncTx(ctx, tx, enrolment)
}
