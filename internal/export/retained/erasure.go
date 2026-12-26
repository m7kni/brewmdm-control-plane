// Package retained identifies the devices in stored fleet exports and removes
// the exports of an erased one.
package retained

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// DeviceMember names the exact agent identity column, if the model has one.
func DeviceMember(model string) string {
	switch model {
	case "devices", "installed-packages", "vulnerability-findings", "compliance-posture-devices":
		return "deviceId"
	case "operations-outcomes":
		return "endpointId"
	default:
		return ""
	}
}

// EraseDeviceContent removes, in the erasure transaction, the content of every
// export that names the device. An export with a device taken out of it was
// never downloadable, so nothing of it is kept. Job and audit counts stay.
// Package rollups name no devices. Keep their historical bytes but remove
// the whole contributor index so only fleet readers can still open them.
func EraseDeviceContent(ctx context.Context, tx pgx.Tx, target uuid.UUID) error {
	if _, err := tx.Exec(ctx, `LOCK TABLE materialized_export_artifacts IN SHARE ROW EXCLUSIVE MODE NOWAIT`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM materialized_export_artifacts WHERE export_id IN (
		SELECT d.export_id FROM materialized_export_devices d
		JOIN materialized_export_jobs j ON j.id=d.export_id
		WHERE d.device_id=$1 AND j.model <> 'package-rollups')`, target); err != nil {
		return err
	}
	// The erased identifier goes too, with the rest of what its exports named.
	_, err := tx.Exec(ctx, `DELETE FROM materialized_export_devices WHERE export_id IN (
		SELECT export_id FROM materialized_export_devices WHERE device_id=$1)`, target)
	return err
}
