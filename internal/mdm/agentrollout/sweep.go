package agentrollout

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
)

// Sweep sends each Mac the trust profile it is due, settles deliveries that
// ended, replaces the profiles that carried their tokens, and starts a delivery
// for each Mac that is due one. A Mac due one that reports no agent is asked for
// its installed apps again. A fault or a busy Mac does not stop the others; the
// next sweep tries it again.
func (service *Service) Sweep(ctx context.Context) error {
	if service == nil {
		return ErrInvalid
	}
	trust := service.sweepTrust(ctx)
	settle := service.eachMac(ctx, func(cursor uuid.UUID) (pgx.Rows, error) {
		return service.pool.Query(ctx, settlingDeliveriesSQL, cursor, service.limits.SweepEnrolments)
	}, service.settle)
	if !service.canMint() {
		return errors.Join(trust, settle)
	}
	clearTokens := service.eachMac(ctx, func(cursor uuid.UUID) (pgx.Rows, error) {
		return service.pool.Query(ctx, clearableDeliveriesSQL, cursor, service.limits.ClearWindowSeconds, service.limits.SweepEnrolments)
	}, service.clearToken)
	right, err := installRight()
	if err != nil {
		return errors.Join(trust, settle, clearTokens, err)
	}
	var agentless []uuid.UUID
	start := service.eachMac(ctx, func(cursor uuid.UUID) (pgx.Rows, error) {
		return service.pool.Query(ctx, dueEnrolmentsSQL, right, service.limits.AttemptsPerGeneration, service.limits.RetryAfterSeconds, service.limits.LapsedRetryAfterSeconds, cursor, service.limits.SweepEnrolments)
	}, func(ctx context.Context, tx pgx.Tx, mac sweepItem) error {
		found, due, err := scanTarget(tx.QueryRow(ctx, dueTargetSQL, right, service.limits.AttemptsPerGeneration, service.limits.RetryAfterSeconds, service.limits.LapsedRetryAfterSeconds, mac.id))
		if err != nil || !due {
			return err
		}
		_, installed, err := agentVariant(ctx, tx, mac.id)
		if err != nil {
			return err
		}
		if !installed {
			agentless = append(agentless, mac.id)
			return nil
		}
		_, err = service.start(ctx, tx, mac.id, found, false)
		return err
	})
	return errors.Join(trust, settle, clearTokens, start, service.refreshAppLists(ctx, agentless))
}

// refreshAppLists asks each Mac for its installed apps unless one was asked
// within the refresh interval or has not been answered yet.
func (service *Service) refreshAppLists(ctx context.Context, enrolments []uuid.UUID) error {
	var result error
	for _, enrolment := range enrolments {
		if ctx.Err() != nil {
			break
		}
		_, err := inventory.EnqueueScheduledInstalledApplicationsEvery(ctx, service.pool, enrolment, time.Now().UTC(), seconds(service.limits.AppListRefreshSeconds))
		result = errors.Join(result, err)
	}
	return result
}

// sweepItem is one page row: a delivery or enrolment, and its Mac.
type sweepItem struct {
	id, enrolment uuid.UUID
	channel       string
}

// eachMac runs apply for every row page returns, each in its own transaction
// under the Mac's channel lock. apply must read its facts again: the page was
// read without the lock.
func (service *Service) eachMac(ctx context.Context, page func(cursor uuid.UUID) (pgx.Rows, error), apply func(context.Context, pgx.Tx, sweepItem) error) error {
	var result error
	cursor := uuid.Nil
	for ctx.Err() == nil {
		rows, err := page(cursor)
		if err != nil {
			return errors.Join(result, err)
		}
		items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (sweepItem, error) {
			var item sweepItem
			err := row.Scan(&item.id, &item.enrolment, &item.channel)
			return item, err
		})
		if err != nil {
			return errors.Join(result, err)
		}
		for _, item := range items {
			result = errors.Join(result, store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
				locked, err := lockMac(ctx, tx, item.enrolment, item.channel)
				if err != nil || !locked {
					return err
				}
				return apply(ctx, tx, item)
			}))
			cursor = item.id
		}
		if len(items) < service.limits.SweepEnrolments {
			break
		}
	}
	return errors.Join(result, ctx.Err())
}

// lockMac takes the Mac's channel without waiting, then its command target. It
// returns false while another writer has the Mac.
func lockMac(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, channel string) (bool, error) {
	locked, err := mdmboundary.TryLockDeviceChannel(ctx, tx, channel)
	if err != nil || !locked {
		return false, err
	}
	_, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
	return err == nil, err
}

func (service *Service) settle(ctx context.Context, tx pgx.Tx, item sweepItem) error {
	current, err := scanDelivery(tx.QueryRow(ctx, lockDeliverySQL, item.id))
	if err != nil || !current.live() {
		return err
	}
	reason, err := readReason(ctx, tx, settleDeliveryReasonSQL, current.id)
	if err != nil || reason == "" {
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if err := closeDelivery(ctx, tx, current, reason, now); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, withdrawInstallSQL, current.installCommand, current.enrolment)
	return err
}

// start records a delivery and queues its profile command. The command holds
// only the shared placeholder; Materialise builds the profile, with its token,
// when the Mac collects it.
func (service *Service) start(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, found target, ownerRequested bool) (delivery, error) {
	// The Mac must know which key to accept before it enrols.
	if err := service.sendTrust(ctx, tx, enrolment); err != nil {
		return delivery{}, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return delivery{}, err
	}
	value := delivery{id: uuid.New(), enrolment: enrolment, generation: found.generation, sourceGroup: found.sourceGroup, targetGroup: found.targetGroup, installCommand: uuid.New(), policyRevision: found.revision, state: StateQueued, createdAt: now}
	if err := service.queueCommand(ctx, tx, value.installCommand, enrolment, "InstallProfile", []byte("BREWMDM-SEALED:InstallProfile"), now); err != nil {
		return delivery{}, err
	}
	err = tx.QueryRow(ctx, `INSERT INTO mdm_agent_rollout_deliveries(id,enrolment_id,authentication_generation,source_group_id,policy_revision,target_group_id,attempt,owner_requested,install_command_id,state,created_at)
 SELECT $1,$2,$3,$4,$5,$6,COALESCE(max(attempt),0)+1,$7,$8,'queued',$9 FROM mdm_agent_rollout_deliveries WHERE enrolment_id=$2 AND authentication_generation=$3
 RETURNING attempt`, value.id, enrolment, value.generation, value.sourceGroup, value.policyRevision, value.targetGroup, ownerRequested, value.installCommand, now).Scan(&value.attempt)
	return value, err
}

// queueCommand appends one command to the enrolment's queue. The caller holds
// the Mac's locks and has checked it is e.enrolment_type='device' on its device
// channel, with the right to install profiles.
func (service *Service) queueCommand(ctx context.Context, tx pgx.Tx, id, enrolment uuid.UUID, requestType string, raw []byte, now time.Time) error {
	if err := commandorigin.Insert(ctx, tx, commandorigin.Automatic("agent rollout"), id, id.String(), requestType, raw, now.Add(seconds(service.limits.CommandLifetimeSeconds))); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)
 SELECT $1,$2,$3,COALESCE(max(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, uuid.New(), enrolment, id)
	return err
}

// clearCommandSQL is the ID of the command that takes a delivery's token off
// its Mac. It follows from the delivery, so one is queued at most once.
const clearCommandSQL = `md5('brewmdm.agent-rollout.clear/'||delivery.id::text)::uuid`

const clearableFrom = ` FROM mdm_agent_rollout_deliveries delivery
 JOIN mdm_enrolments e ON e.id=delivery.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 WHERE delivery.state IN ('enrolled','closed') AND delivery.delivered_at IS NOT NULL
 AND delivery.settled_at>clock_timestamp()-make_interval(secs=>$2)
 AND d.authentication_generation=delivery.authentication_generation AND ` + activeEnrolmentSQL + `
 AND NOT EXISTS (SELECT 1 FROM mdm_agent_rollout_deliveries later WHERE later.enrolment_id=delivery.enrolment_id
  AND later.authentication_generation=delivery.authentication_generation AND later.attempt>delivery.attempt)
 AND NOT EXISTS (SELECT 1 FROM mdm_commands cleared WHERE cleared.id=` + clearCommandSQL + `)`

const clearableDeliveriesSQL = `SELECT delivery.id,delivery.enrolment_id,e.device_channel_id` + clearableFrom + ` AND delivery.id>$1 ORDER BY delivery.id LIMIT $3`

// While the Mac is still in a rollout group it keeps the profile without a
// token; otherwise the profile goes.
const clearableDeliverySQL = `SELECT ` + clearCommandSQL + `,` + runtimesettings.AgentRolloutCoversEnrolmentSQL + `,
 COALESCE((SELECT token.endpoint_update_variant FROM preauthorized_enrollment_authorizations token WHERE token.managed_delivery_id=delivery.id
  ORDER BY token.created_at DESC,token.id DESC LIMIT 1),'')` + clearableFrom + ` AND delivery.id=$1`

// clearToken replaces the profile of an ended delivery with one that carries
// no token, or removes it. The token has already stopped working; this only
// stops it staying readable on the Mac.
func (service *Service) clearToken(ctx context.Context, tx pgx.Tx, item sweepItem) error {
	var id uuid.UUID
	var covered bool
	var variantText string
	err := tx.QueryRow(ctx, clearableDeliverySQL, item.id, service.limits.ClearWindowSeconds).Scan(&id, &covered, &variantText)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	variant, known := updatevariant.Parse(variantText)
	if !covered || !known {
		raw, err := removeProfileCommand(id.String())
		if err != nil {
			return err
		}
		return service.queueCommand(ctx, tx, id, item.enrolment, "RemoveProfile", raw, now)
	}
	origin, approvalOrigin, err := service.origins(ctx, tx)
	if err != nil {
		return err
	}
	profile, err := enrolmentProfile(variant, origin, approvalOrigin, "")
	if err != nil {
		return err
	}
	raw, err := installProfileCommand(id.String(), profile)
	if err != nil {
		return err
	}
	return service.queueCommand(ctx, tx, id, item.enrolment, "InstallProfile", raw, now)
}
