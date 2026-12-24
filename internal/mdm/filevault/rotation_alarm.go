package filevault

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// InvalidateRotationAlarmExamination expires a prior no-op examination when a
// scheduled attempt on the current escrow newly fails or becomes unknown. The
// caller must have just persisted that transition in this transaction while
// holding the device's FileVault custody lock. No-op examinations hold that same
// lock, so a later failure invalidates the mark and a later examination consumes
// the failure; neither ordering depends on the application's outcome clock.
//
// Only existing alarm metadata is changed, using the existing retry duration
// and UPDATE authority. This is expiry of the mark's suppression, not a rewrite
// of the outcome timestamp. No mark is inserted and already expired marks are
// never advanced. Replays which did not transition a rotation must not call it.
func InvalidateRotationAlarmExamination(ctx context.Context, tx pgx.Tx, device string, rotation uuid.UUID) error {
	limits, err := adminapi.FileVaultRotationLimitsV1()
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_filevault_rotation_sweep_marks m
 SET examined_at=LEAST(m.examined_at,clock_timestamp()-$3::interval)
 WHERE m.device_channel_id=$1 AND m.sweep='alarm'
 AND EXISTS(SELECT 1 FROM mdm_filevault_rotations r
  JOIN mdm_filevault_prk_escrow p ON p.id=r.from_escrow_id AND p.device_channel_id=r.device_channel_id AND p.state='current'
  WHERE r.id=$2 AND r.device_channel_id=m.device_channel_id AND r.requested_source='schedule' AND r.state IN ('failed','unknown_outcome'))`, device, rotation, limits.Retry().String())
	return err
}
