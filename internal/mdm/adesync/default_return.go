package adesync

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// A return is a new Apple server membership, not a new sync receipt. The
// existing change journal consumes the exact added operation once, even if a
// reset or replay returns it again. Include the server and serial, but not the
// chosen default: changing policy must not make the same return actionable.
const returnedDefaultChange = `substr(encode(sha256(convert_to(jsonb_build_array(
 'ade-default-return/v1',d.server_id,d.serial_number,d.document->>'device_assigned_date')::text,'UTF8')),'hex'),1,32)::uuid`

// Reopening a successful automatic assignment requires a positive provider
// departure and return. Apple gives an added operation the same date as the
// device's server assignment. The current projection must be that explicit
// empty add from the incremental feed. A later delete or profile observation
// invalidates it. Order the delete before the add in provider time and keep
// the confirmation, departure and return in receipt order. A full snapshot can
// confirm the exact profile without an assigned operation in the delta log.
const returnedDefaultEligible = defaultAssignmentUncontested + `
 AND d.document->>'op_type'='added' AND d.document->>'op_date'=d.document->>'device_assigned_date'
 AND NOT EXISTS (
   SELECT 1 FROM mdm_ade_device_operations later
   WHERE later.server_id=d.server_id AND later.serial_number=d.serial_number
   AND later.op_date::timestamptz >= (d.document->>'device_assigned_date')::timestamptz
   AND (later.op_type='deleted' OR later.document->>'profile_uuid' IS NOT NULL OR later.document->>'profile_status' IN ('assigned','pushed'))
 )
 AND NOT EXISTS (
   SELECT 1 FROM mdm_ade_profile_assignments legacy
   WHERE legacy.server_id=d.server_id AND legacy.serial_number=d.serial_number AND legacy.state='SUCCESS' AND legacy.intent_id IS NULL
 )
 AND EXISTS (
   SELECT 1 FROM mdm_ade_bridge_assignment_receipts a
   JOIN mdm_ade_default_assignment_intents i USING (intent_id)
   JOIN mdm_ade_profile_changes c ON c.id=i.change_id
   JOIN mdm_ade_profile_change_devices v ON v.change_id=c.id AND v.serial_number=a.serial_number
   WHERE a.server_id=d.server_id AND a.serial_number=d.serial_number AND a.state='SUCCESS'
   AND c.requested_by_user_id IS NULL AND c.readback_current>0 AND v.result='assigned'
   AND EXISTS (
     SELECT 1 FROM mdm_ade_bridge_observations observed
     JOIN mdm_ade_sync_receipts confirmed ON confirmed.receipt_id=observed.receipt_id
     WHERE observed.serial_number=a.serial_number AND NOT observed.deleted
     AND observed.profile_uuid=a.profile_uuid AND observed.profile_status IN ('assigned','pushed')
     AND confirmed.server_id=a.server_id AND confirmed.credential_version=a.credential_version
     AND confirmed.sync_started_at>a.observed_at AND confirmed.sync_completed_at<=c.resolved_at
     AND EXISTS (
       SELECT 1 FROM mdm_ade_bridge_observations deleted
       JOIN mdm_ade_sync_receipts loss ON loss.receipt_id=deleted.receipt_id
       JOIN mdm_ade_device_operations gone ON gone.server_id=loss.server_id AND gone.serial_number=deleted.serial_number AND gone.op_type='deleted'
       JOIN mdm_ade_bridge_readbacks rb ON rb.server_id=loss.server_id AND rb.serial_number=deleted.serial_number
       JOIN mdm_ade_sync_receipts witness ON witness.receipt_id=rb.receipt_id
       WHERE deleted.serial_number=a.serial_number AND deleted.deleted AND loss.server_id=a.server_id
       AND NOT loss.full_fetch AND loss.sync_started_at>confirmed.sync_completed_at
       AND NOT witness.full_fetch AND witness.sync_started_at>=loss.sync_started_at
       AND gone.op_date::timestamptz < (d.document->>'device_assigned_date')::timestamptz
       AND (EXISTS (
         SELECT 1 FROM mdm_ade_device_operations prior
         WHERE prior.server_id=gone.server_id AND prior.serial_number=gone.serial_number
         AND prior.op_type<>'deleted' AND prior.op_date::timestamptz < gone.op_date::timestamptz
         AND prior.document->>'profile_uuid'=a.profile_uuid AND prior.document->>'profile_status' IN ('assigned','pushed')
       ) OR (confirmed.full_fetch AND NOT EXISTS (
         -- The change's current readback count is for the batch. For a
         -- full-only confirmation, rule out contrary observations for this serial.
         SELECT 1 FROM mdm_ade_bridge_observations contrary
         JOIN mdm_ade_sync_receipts r ON r.receipt_id=contrary.receipt_id
         WHERE contrary.serial_number=a.serial_number AND r.server_id=a.server_id AND r.credential_version=a.credential_version
         AND r.sync_completed_at>a.observed_at AND r.sync_completed_at<=confirmed.sync_completed_at
         AND (contrary.deleted
           OR (contrary.profile_uuid IS NOT DISTINCT FROM a.profile_uuid AND (contrary.profile_status IS NULL OR contrary.profile_status NOT IN ('assigned','pushed')))
           OR (contrary.profile_uuid IS DISTINCT FROM a.profile_uuid AND (contrary.profile_uuid IS NULL OR contrary.profile_status IS DISTINCT FROM 'removed')))
       )))
       AND NOT EXISTS (
         SELECT 1 FROM mdm_ade_bridge_observations newer
         JOIN mdm_ade_sync_receipts r ON r.receipt_id=newer.receipt_id
         WHERE newer.serial_number=a.serial_number AND r.server_id=a.server_id AND r.sync_started_at>=loss.sync_started_at
         AND NOT newer.deleted AND (newer.profile_uuid IS NOT NULL OR newer.profile_status IN ('assigned','pushed'))
       )
     )
   )
 )`

// NextReturnedDefault selects one repeat assignment for the existing pending
// change slot. The caller must insert that change before releasing the profile
// row. The original arrival queue and its completed rows stay intact.
func NextReturnedDefault(ctx context.Context, tx pgx.Tx, server string) (id uuid.UUID, serial, profile string, err error) {
	err = tx.QueryRow(ctx, `SELECT `+returnedDefaultChange+`,d.serial_number,p.profile_uuid
 FROM mdm_ade_devices d JOIN mdm_ade_profile_defaults q ON q.server_id=d.server_id AND q.platform=(`+defaultAssignmentPlatform+`)
 JOIN mdm_ade_profiles p ON p.server_id=q.server_id AND p.profile_uuid=q.profile_uuid
 WHERE d.server_id=$1 AND p.retired_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM mdm_ade_profile_changes pending WHERE pending.server_id=d.server_id AND pending.outcome='pending')
 AND NOT EXISTS (SELECT 1 FROM mdm_ade_profile_changes used WHERE used.id=`+returnedDefaultChange+`)
 AND `+returnedDefaultEligible+`
 ORDER BY d.serial_number LIMIT 1 FOR SHARE OF p`, server).Scan(&id, &serial, &profile)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return id, serial, profile, err
}
