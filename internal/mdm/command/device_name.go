package command

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/devicename"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/plist"
)

// reconcileDeviceName runs only on a new, acknowledged device-channel
// DeviceInformation result, under the queue's existing target mutation locks.
// A naming failure must not withhold the inventory result itself.
func (queue *PostgresQueue) reconcileDeviceName(ctx context.Context, tx pgx.Tx, enrolment, observation uuid.UUID, now time.Time) error {
	sp, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = sp.Rollback(ctx) }()
	if err := queue.enqueueDeviceName(ctx, sp, enrolment, observation, now); err != nil {
		obs.Logger(ctx).WarnContext(ctx, "MDM device name reconciliation skipped")
		return sp.Rollback(ctx)
	}
	return sp.Commit(ctx)
}

func (queue *PostgresQueue) enqueueDeviceName(ctx context.Context, tx pgx.Tx, enrolment, observation uuid.UUID, now time.Time) error {
	// The first acknowledged name seeds intent once. A later observation is
	// evidence, not permission to overwrite a manual edit or an explicit clear.
	var observed, host *string
	err := tx.QueryRow(ctx, `SELECT max(value #>> '{}'::text[]) FILTER (WHERE path='DeviceInformation/QueryResponses/DeviceName'),
 max(value #>> '{}'::text[]) FILTER (WHERE path='DeviceInformation/QueryResponses/HostName')
 FROM mdm_inventory_facts WHERE enrolment_id=$1 AND command_id=$2 AND request_type='DeviceInformation' AND jsonb_typeof(value)='string'`, enrolment, observation).Scan(&observed, &host)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO device_logical_names(enrolment_id,logical_name)
 SELECT $1,COALESCE(NULLIF(btrim($2::text),''),NULLIF(btrim($3::text),'')) WHERE COALESCE(NULLIF(btrim($2::text),''),NULLIF(btrim($3::text),'')) IS NOT NULL
 ON CONFLICT(enrolment_id) DO NOTHING`, enrolment, observed, host); err != nil {
		return err
	}
	if observed == nil {
		return nil
	}
	var rights int64
	err = tx.QueryRow(ctx, `SELECT r.rights_mask FROM mdm_enrolments e JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id
 `+inventory.EnrolmentNames("e.id")+`
 WHERE e.id=$1 AND e.ade AND e.enabled AND NOT e.checked_out AND NOT names.edited`, enrolment).Scan(&rights)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	template := runtimesettings.ADEDeviceNameTemplate.GetOrDefault(ctx, runtimesettings.NewStore(queue.pool, runtimesettings.Shipped).InTx(tx))
	if template == "" {
		return nil
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return err
	}
	intended, err := devicename.Intended(ctx, tx, enrolment, target, rights, template)
	if err != nil || intended == nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE device_logical_names SET logical_name=$2,updated_at=$3 WHERE enrolment_id=$1 AND updated_by_user_id IS NULL AND logical_name IS DISTINCT FROM $2`, enrolment, *intended, now); err != nil {
		return err
	}
	var observedHost string
	if host != nil {
		observedHost = *host
	}
	fields := devicename.DriftFields(target, *intended, *observed, observedHost)
	if fields == nil {
		return nil
	}
	// Leave existing Settings work alone. The next inventory reply reconciles
	// again, rather than accumulating duplicates or superseding a human request.
	var pending bool
	err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND c.request_type=$2 AND q.state IN ('queued','in_flight') AND c.expires_at>$3)`, enrolment, devicename.Command, now).Scan(&pending)
	if err != nil || pending {
		return err
	}
	commandID, commandUUID := uuid.New(), uuid.NewString()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": fields})
	if err != nil {
		return err
	}
	if err := commandorigin.Insert(ctx, tx, commandorigin.Automatic("device naming policy"), commandID, commandUUID, devicename.Command, raw, now.Add(DefaultCommandTTL)); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT $1,$2,$3,COALESCE(MAX(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, uuid.New(), enrolment, commandID)
	return err
}
