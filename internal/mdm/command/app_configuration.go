package command

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

func (queue *PostgresQueue) materialiseAppConfiguration(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, next mdmdb.LockNextMDMCommandForEnrolmentRow, publication *customattribute.PublicationRead, now time.Time) ([]byte, error) {
	var raw []byte
	var err error
	if appconfig.IsServerPlaceholder(next.RawPayload) {
		raw, err = appconfig.MaterialiseServer(ctx, tx, queue.profileDispatchCustody, queue.serverApp, enrolment, next.RawPayload, next.CommandUuid)
		if errors.Is(err, appconfig.ErrServerObsolete) {
			// The setting was cleared or the device moved on: the body no longer applies.
			_, markErr := mdmdb.New(tx).MarkMDMCommandTerminal(ctx, mdmdb.MarkMDMCommandTerminalParams{QueueID: next.QueueID, State: string(StateFailed), UpdatedAt: pgconv.Timestamptz(now.UTC())})
			return nil, markErr
		}
	} else {
		raw, err = appconfig.MaterialiseWithServer(ctx, tx, queue.profileDispatchCustody, queue.serverApp, enrolment, fromPGUUID(next.QueueID), next.CommandUuid)
	}
	if errors.Is(err, appconfig.ErrUndeliverable) {
		return nil, parkSecretUnavailable(ctx, tx, next.QueueID, now)
	}
	if err != nil {
		return nil, err
	}
	wire, _, parkReason, err := queue.expandDeliveryVariables(ctx, tx, enrolment, next.RequestType, next.CommandUuid, raw, publication)
	if len(wire) == 0 || &wire[0] != &raw[0] {
		clear(raw)
	}
	if err != nil {
		return nil, err
	}
	if parkReason != "" {
		return nil, parkVariableUnresolved(ctx, tx, next.QueueID, next.RequestType, parkReason, now)
	}
	return wire, nil
}

// WithDeclarativeAppConfigurations binds the maintenance queue to the app
// publisher. The device command poll does not get asset custody.
func (queue *PostgresQueue) WithDeclarativeAppConfigurations(delivery *appconfig.DeclarativeDelivery) *PostgresQueue {
	queue.declarativeApps = delivery
	return queue
}

// WithMaintenanceRetries attaches the two independent schedules to the
// maintenance queue. Explicit command delivery never consults them.
func (queue *PostgresQueue) WithMaintenanceRetries(apps, verification *mdm.EnrolmentRetries) *PostgresQueue {
	queue.appRetries, queue.verificationRetries = apps, verification
	return queue
}

// SweepAppConfigurationPage advances a bounded page of targets, scheduling
// push through the existing Settings queue. A nil next cursor starts a new pass.
func (queue *PostgresQueue) SweepAppConfigurationPage(ctx context.Context, after uuid.UUID, limit int) (uuid.UUID, error) {
	if queue == nil || queue.pool == nil || limit <= 0 {
		return after, ErrInvalidCommand
	}
	return appconfig.SweepPage(ctx, queue.pool, after, limit, queue.now().UTC().Add(DefaultCommandTTL), queue.declarativeApps, queue.serverApp, queue.appRetries)
}

// WithServerAppConfiguration makes the queue build the management app's server
// address and organisation name (#4393) for every iPhone and iPad that has the
// app, on the Settings route and, through the maintenance sweep, the
// declarative one. Without it nothing is added.
func (queue *PostgresQueue) WithServerAppConfiguration(source appconfig.ServerSource) *PostgresQueue {
	queue.serverApp = source
	return queue
}
