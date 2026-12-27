package update

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func (service *Service) AssignRing(ctx context.Context, session auth.Session, deviceID string, ring Ring) error {
	device, ok := canonicalid.Parse(deviceID)
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil || !ok || !knownRing(ring) {
		return ErrInvalidInput
	}
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return ErrUnavailable
		}
		now, err := databaseNow(ctx, tx)
		if err != nil {
			return err
		}
		actor, err := authorizeFresh(ctx, tx, session, now, authz.FleetRingManage)
		if err != nil {
			return err
		}
		resolvedActor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.FleetRingManage, auth.LockNone)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		decision, err := auth.Decide(ctx, tx, resolvedActor, auth.OperationFor("update.ring.assign", authz.FleetRingManage),
			devicescope.Target{Kind: devicescope.TargetEndpoint, ID: device})
		if err != nil {
			return ErrUnavailable
		}
		if decision.Result == auth.Invisible {
			return ErrNotFound
		}
		if decision.Result != auth.Permit {
			return ErrForbidden
		}
		var current string
		err = tx.QueryRow(ctx, `SELECT update_ring FROM managed_endpoints WHERE id = $1 AND status = 'active' FOR UPDATE`, device).Scan(&current)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return ErrUnavailable
		}
		if current == string(ring) {
			return nil
		}
		facts, err := secrettarget.AccessFacts(ctx, tx, actor.String())
		if err != nil {
			return ErrUnavailable
		}
		if facts["ring"] {
			return ErrForbidden
		}
		if tag, err := tx.Exec(ctx, `UPDATE managed_endpoints SET update_ring = $2 WHERE id = $1 AND status = 'active'`, device, ring); err != nil || tag.RowsAffected() != 1 {
			return ErrUnavailable
		}
		entry, err := audit.NewDeviceUpdateRingAssigned(actor.String(), device.String(), string(ring), now)
		if err != nil || service.appender.Append(ctx, tx, entry) != nil {
			return ErrUnavailable
		}
		if auth.RecordAgentResource(ctx, tx, device.String()) != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err == nil {
		return nil
	}
	return mapStoreError(err)
}

func knownRing(ring Ring) bool {
	switch ring {
	case RingCanary, RingEarly, RingBroad:
		return true
	default:
		return false
	}
}
