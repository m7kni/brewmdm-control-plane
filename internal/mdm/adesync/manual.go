package adesync

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ManualCooldownError means the Owner's request was refused before any provider call.
type ManualCooldownError struct{ RetryAfterSeconds int64 }

func (*ManualCooldownError) Error() string { return "manual ADE sync is cooling down" }

// ManualSyncRunner admits an Owner's explicit run, independently of the automatic schedule.
type ManualSyncRunner struct {
	pool     *pgxpool.Pool
	appender audit.Appender
}

// NewManualSyncRunner requires the application pool and transactional audit appender.
func NewManualSyncRunner(pool *pgxpool.Pool, appender audit.Appender) (*ManualSyncRunner, error) {
	if pool == nil || appender == nil {
		return nil, ErrInvalid
	}
	return &ManualSyncRunner{pool: pool, appender: appender}, nil
}

// Run uses the bound service's verified server ID. Credential renewal for that
// server does not reset the cooldown. No provider work begins before the
// admission and actor audit commit, and the admission stands even if sync fails.
func (r *ManualSyncRunner) Run(ctx context.Context, session auth.Session, service *Service) error {
	if service == nil || time.Duration(service.syncLimits.ManualCooldownSeconds)*time.Second <= operationTimeout {
		return ErrInvalid
	}
	if err := r.admit(ctx, session, service.binding.ServerID, service.syncLimits.ManualCooldownSeconds); err != nil {
		return err
	}
	return service.Sync(ctx)
}

// RequireManualSyncOwner checks the browser Owner or Admin session or the exact
// live structural Owner grant. Use it at admission and before provider exchanges.
func RequireManualSyncOwner(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	if session.AgentGrant == nil {
		return auth.RequireAdministrativeSession(ctx, tx, session.UserID, session.ID)
	}
	err := auth.RequireAgentGrant(ctx, tx, session, "", true)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return auth.ErrOwnerSessionUnavailable
	}
	return err
}

func (r *ManualSyncRunner) admit(ctx context.Context, session auth.Session, server string, cooldownSeconds int64) error {
	return store.WithTx(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := RequireManualSyncOwner(ctx, tx, session); err != nil {
			return err
		}
		var admittedAt time.Time
		err := tx.QueryRow(ctx, `INSERT INTO mdm_ade_manual_sync_cooldowns(server_id, admitted_at)
 VALUES ($1, clock_timestamp())
 ON CONFLICT (server_id) DO UPDATE SET admitted_at=clock_timestamp()
 WHERE mdm_ade_manual_sync_cooldowns.admitted_at + make_interval(secs => $2::double precision) <= clock_timestamp()
 RETURNING admitted_at`, server, cooldownSeconds).Scan(&admittedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			var retry int64
			if err := tx.QueryRow(ctx, `SELECT greatest(1, ceil(extract(epoch FROM
 (admitted_at + make_interval(secs => $2::double precision) - clock_timestamp()))))::bigint
 FROM mdm_ade_manual_sync_cooldowns WHERE server_id=$1`, server, cooldownSeconds).Scan(&retry); err != nil {
				return ErrUnavailable
			}
			return store.ExpectedRollback(&ManualCooldownError{RetryAfterSeconds: retry})
		}
		if err != nil {
			return ErrUnavailable
		}
		actor, err := canonicalid.Read(session.UserID)
		if err != nil {
			return auth.ErrOwnerSessionUnavailable
		}
		entry, err := audit.NewMDMADEManualSyncRequested(actor, admittedAt.UTC())
		auditCtx := ctx
		if use := session.AgentUseID(); use.Valid {
			auditCtx = audit.WithAgentUse(ctx, use.UUID)
		}
		if err != nil || r.appender.Append(auditCtx, tx, entry) != nil {
			return ErrUnavailable
		}
		return nil
	})
}
