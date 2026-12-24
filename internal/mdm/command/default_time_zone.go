package command

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/timezone"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/plist"
)

// reconcileDefaultTimeZone sends the default time zone once for each automated
// enrolment of a supervised iPhone or iPad (#4536). It runs on an acknowledged
// DeviceInformation result, the first evidence of supervision after an
// Authenticate, under the queue's existing target mutation locks. A failure must
// not withhold the inventory result; the next one tries again.
func (queue *PostgresQueue) reconcileDefaultTimeZone(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, now time.Time) error {
	sp, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = sp.Rollback(ctx) }()
	if err := queue.enqueueDefaultTimeZone(ctx, sp, enrolment, now); err != nil {
		obs.Logger(ctx).WarnContext(ctx, "MDM default time zone skipped")
		return sp.Rollback(ctx)
	}
	return sp.Commit(ctx)
}

func (queue *PostgresQueue) enqueueDefaultTimeZone(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, now time.Time) error {
	var rights int64
	var generation uuid.UUID
	err := tx.QueryRow(ctx, `SELECT r.rights_mask,d.authentication_generation
 FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id
 WHERE e.id=$1 AND e.ade AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND d.platform='ios' AND d.authentication_generation IS NOT NULL
 AND NOT EXISTS (SELECT 1 FROM mdm_enrolment_time_zones z WHERE z.enrolment_id=e.id AND z.authentication_generation=d.authentication_generation)`, enrolment).Scan(&rights, &generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return err
	}
	if timezone.Eligible(target, rights) != nil {
		return nil
	}
	zone, err := runtimesettings.ADEDefaultTimeZone.Get(ctx, runtimesettings.NewStore(queue.pool, runtimesettings.Shipped).InTx(tx))
	if err != nil {
		return err
	}
	// An empty setting is decided too. A default chosen later is for later
	// enrolments, not for a device that is already in use.
	var sentZone *string
	var sentQueue *uuid.UUID
	if zone != "" {
		commandID, commandUUID, queueID := uuid.New(), uuid.NewString(), uuid.New()
		raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": timezone.Fields(zone)})
		if err != nil {
			return err
		}
		if err := commandorigin.Insert(ctx, tx, commandorigin.Automatic("default time zone"), commandID, commandUUID, timezone.Command, raw, now.Add(DefaultCommandTTL)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT $1,$2,$3,COALESCE(MAX(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, queueID, enrolment, commandID); err != nil {
			return err
		}
		sentZone, sentQueue = &zone, &queueID
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_enrolment_time_zones(enrolment_id,authentication_generation,time_zone,queue_id,decided_at) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT(enrolment_id) DO UPDATE SET authentication_generation=EXCLUDED.authentication_generation,time_zone=EXCLUDED.time_zone,queue_id=EXCLUDED.queue_id,decided_at=EXCLUDED.decided_at`, enrolment, generation, sentZone, sentQueue, now)
	return err
}
