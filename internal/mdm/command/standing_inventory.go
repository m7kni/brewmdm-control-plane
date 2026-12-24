package command

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// recordStandingInventory is called only on the authenticated first in-flight
// ACK transition, under the same target and queue locks as settlement.
func recordStandingInventory(ctx context.Context, tx pgx.Tx, queue, enrolment, command pgtype.UUID, channel string, raw []byte, at time.Time) error {
	generation, err := mdmboundary.ReadAuthenticationGeneration(ctx, tx, channel)
	if err != nil || !generation.Valid || fromPGUUID(generation) == uuid.Nil {
		return err
	}
	limits, err := observation.LimitsV1()
	if err != nil {
		return err
	}
	var request []byte
	if err := tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(raw_payload)::bigint+$2 <= $3 THEN raw_payload END
 FROM mdm_commands WHERE id=$1 AND request_type='InstalledApplicationList'`, command, len(raw), limits.SweepInventoryBytes).Scan(&request); err != nil {
		return err
	}
	refusal, listed := "too-large", 0
	if request != nil {
		refusal, listed = observation.CheckStandingInventory(request, raw)
	}
	complete := raw
	if refusal != "" {
		complete = nil
		obs.Logger(ctx).WarnContext(ctx, "installed application list refused for standing assignments", "reason", refusal, "rows", listed, "enrolment_id", fromPGUUID(enrolment))
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_catalogue_inventory_receipts
 (queue_id,enrolment_id,command_id,device_channel_id,authentication_generation,received_at,raw_payload)
 VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (queue_id) DO NOTHING`, queue, enrolment, command, channel, generation, at, complete)
	if err != nil || complete == nil {
		return err
	}
	return observation.UpdatePatcherClaimTx(ctx, tx, fromPGUUID(enrolment), observation.PatcherEvent{Inventory: complete})
}
