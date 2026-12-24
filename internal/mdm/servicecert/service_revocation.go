package servicecert

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// An Owner revokes the pair, including any earlier live generation. The
// maintenance sweep has no actor and revokes every removed device's leaves,
// even if deletion has already cascaded through the delivery history.
func revokeServiceLeaves(ctx context.Context, tx pgx.Tx, configuration, enrolment, actor uuid.UUID) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('mdm_service_ca_revocations'))`); err != nil {
		return ErrUnavailable
	}
	rows, err := tx.Query(ctx, `UPDATE mdm_service_ca_issued_certificates l SET revoked_at=clock_timestamp(),revocation_reason=5
 WHERE l.revoked_at IS NULL AND l.not_after>clock_timestamp() AND (
 ($1 AND l.configuration_id=$2 AND l.enrolment_id=$3) OR
 (NOT $1 AND NOT EXISTS(SELECT FROM mdm_enrolments e WHERE e.id=l.enrolment_id AND e.enabled AND NOT e.checked_out
 AND NOT EXISTS(SELECT FROM mdm_device_channel_reinstatements h WHERE h.device_channel_id=e.device_channel_id AND h.retired_at>=l.issued_at)
 AND NOT EXISTS(SELECT FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id))))
 RETURNING l.enrolment_id,l.issuer_id,l.serial`, actor != uuid.Nil, configuration, enrolment)
	if err != nil {
		return ErrUnavailable
	}
	defer rows.Close()
	var events []audit.Entry
	for rows.Next() {
		var device, issuer uuid.UUID
		var serial []byte
		if err := rows.Scan(&device, &issuer, &serial); err != nil {
			return ErrUnavailable
		}
		entry, err := audit.NewServiceLeafRevoked(device, issuer, actor, serial)
		if err != nil {
			return ErrUnavailable
		}
		events = append(events, entry)
	}
	if rows.Err() != nil {
		return ErrUnavailable
	}
	for _, entry := range events {
		if err := appendAudit(ctx, tx, entry, nil); err != nil {
			return err
		}
	}
	return nil
}
