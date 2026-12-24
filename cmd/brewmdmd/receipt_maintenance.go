package main

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	limits "github.com/m7kni/brewmdm-protocol/go/maintenance"
)

type receiptMaintenanceFailure struct{ reason string }

func (failure *receiptMaintenanceFailure) Error() string {
	switch failure.reason {
	case "pool-unavailable":
		return "receipt maintenance database is unavailable"
	case "authority-invalid":
		return "receipt maintenance database authority is invalid"
	default:
		return "receipt maintenance limits are unavailable"
	}
}
func receiptMaintenanceFailureReason(err error) string {
	if errors.Is(err, config.ErrReceiptMaintenanceConfiguration) {
		return "configuration-invalid"
	}
	var failure *receiptMaintenanceFailure
	if errors.As(err, &failure) {
		switch failure.reason {
		case "pool-unavailable", "authority-invalid", "limits-unavailable":
			return failure.reason
		}
	}
	return ""
}

// This runner owns only an independently authenticated job pool. It never
// receives the request-serving pool, borrows its credential, or uses SET ROLE.
type receiptMaintenanceRunner struct {
	pool    *pgxpool.Pool
	timeout time.Duration
	logger  *slog.Logger
	wait    func(context.Context, time.Duration) bool
}

func newReceiptMaintenanceRuntime(ctx context.Context, process config.Config, logger *slog.Logger) (serviceRunner, func(), error) {
	noop := func() {}
	if ctx == nil || !config.ValidReceiptMaintenanceAuthority(process.ReceiptMaintenanceDatabaseURL, process.Environment) {
		return nil, noop, config.ErrReceiptMaintenanceConfiguration
	}
	bounds, err := adminapi.CohortLimitsV1()
	if err != nil || bounds.OperationTimeoutSeconds == 0 || bounds.OperationTimeoutSeconds > uint64(math.MaxInt64/int64(time.Second)) {
		return nil, noop, &receiptMaintenanceFailure{reason: "limits-unavailable"}
	}
	timeout := time.Duration(bounds.OperationTimeoutSeconds) * time.Second
	work, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	pool, closePool, err := openPool(work, process.ReceiptMaintenanceDatabaseURL, obs.DatabaseReceiptMaintenance)
	if err != nil {
		return nil, noop, config.ErrReceiptMaintenanceConfiguration
	}
	fail := func(reason string) (serviceRunner, func(), error) {
		closePool()
		return nil, noop, &receiptMaintenanceFailure{reason: reason}
	}
	if err = pool.Ping(work); err != nil {
		return fail("pool-unavailable")
	}
	if err = verifyReceiptMaintenanceAuthority(work, pool); err != nil {
		return fail("authority-invalid")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &receiptMaintenanceRunner{pool: pool, timeout: timeout, logger: logger, wait: waitReceiptMaintenanceTick}, closePool, nil
}

func verifyReceiptMaintenanceAuthority(ctx context.Context, pool *pgxpool.Pool) error {
	if ctx == nil || pool == nil {
		return errors.New("receipt maintenance database authority is invalid")
	}
	var valid bool
	// Role flags and both login/session identities are checked, not only the
	// apparent current_user. No member or inheritable elevation path is admitted
	// in either direction; neither role names nor a definer conceal app authority.
	// Table ACLs do not include column-only grants: reject effective receipt
	// access at both levels, including privileges acquired through PUBLIC.
	err := pool.QueryRow(ctx, `SELECT current_user='brewmdm_receipt_maintenance'
 AND session_user=current_user AND r.rolcanlogin AND NOT r.rolinherit
 AND NOT r.rolsuper AND NOT r.rolcreatedb AND NOT r.rolcreaterole
 AND NOT r.rolreplication AND NOT r.rolbypassrls
 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)
 AND has_function_privilege(current_user,'public.prune_mdm_update_latest_resolve_receipts(integer)','EXECUTE')
 AND NOT has_table_privilege(current_user,'public.mdm_update_latest_resolve_receipts','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
 AND NOT has_any_column_privilege(current_user,'public.mdm_update_latest_resolve_receipts','SELECT,INSERT,UPDATE,REFERENCES')
 FROM pg_catalog.pg_roles r WHERE r.rolname=current_user`).Scan(&valid)
	if err != nil || !valid {
		return errors.New("receipt maintenance database authority is invalid")
	}
	return nil
}

func (runner *receiptMaintenanceRunner) Run(ctx context.Context) error {
	if ctx == nil || runner == nil || runner.pool == nil || runner.timeout <= 0 || runner.logger == nil || runner.wait == nil {
		return errors.New("receipt maintenance dependencies are unavailable")
	}
	for {
		if ctx.Err() != nil {
			return nil
		}
		if err := runner.sweep(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			// Cleanup failure is observable but must not cancel unrelated
			// maintenance workers. Retry only on the next ordinary tick: one
			// attempted batch per cadence, never an immediate retry loop.
			runner.logger.WarnContext(ctx, "enforce-latest receipt maintenance sweep failed")
		}
		if !runner.wait(ctx, time.Duration(limits.RetentionMaintenanceV1TransientMaintenanceCadenceSeconds)*time.Second) {
			return nil
		}
	}
}
func (runner *receiptMaintenanceRunner) sweep(ctx context.Context) error {
	work, cancel := context.WithTimeout(ctx, runner.timeout)
	defer cancel()
	// One statement/batch only. The database fixes the protocol-owned transient
	// window and its clock; no caller can shorten a retry window or drain an
	// unbounded backlog in one tick.
	var pruned int
	if err := runner.pool.QueryRow(work, `SELECT public.prune_mdm_update_latest_resolve_receipts($1)`, limits.RetentionMaintenanceV1TransientMaintenanceBatchSize).Scan(&pruned); err != nil {
		return errors.New("receipt maintenance sweep failed")
	}
	runner.logger.InfoContext(ctx, "enforce-latest receipt maintenance sweep completed", "pruned", pruned)
	return nil
}
func waitReceiptMaintenanceTick(ctx context.Context, cadence time.Duration) bool {
	timer := time.NewTimer(cadence)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
