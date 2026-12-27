package maintenance

import (
	"context"
	"crypto/sha256"
	"errors"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	limits "github.com/m7kni/brewmdm-protocol/go/maintenance"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/retentionpolicy"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/retentiondb"
)

// RetentionTask adapts one closed retention class to the scheduler. The
// retention service's receipt is its idempotency proof.
type RetentionTask struct {
	TaskDomain Domain
	Service    *retention.Service
	Class      retention.Class
	Policy     retention.Policy
}

func (task RetentionTask) Domain() Domain { return task.TaskDomain }

func (task RetentionTask) Run(ctx context.Context, runID string, _ int) error {
	if task.Service == nil || task.Policy == nil {
		return ErrUnavailable
	}
	_, err := task.Service.Run(ctx, retention.RunInput{RunID: runID, Class: task.Class, Policy: task.Policy})
	return normalizeTaskUnavailable(err, retention.ErrUnavailable)
}

// TransientRetentionTask deletes expired transient state in batches of the size
// the scheduler resolved for this pass. The first attempt of a run binds that
// size to the run: the deletion receipt's authority covers the batch, so a retry
// after the setting changed must rebuild the same one to read its own receipt,
// and health checks the receipt against the bound size.
type TransientRetentionTask struct {
	Service *retention.Service
	Pool    *pgxpool.Pool
}

func (TransientRetentionTask) Domain() Domain { return DomainTransient }

func (task TransientRetentionTask) Run(ctx context.Context, runIDValue string, batchSize int) error {
	if task.Service == nil || task.Pool == nil || batchSize <= 0 {
		return ErrUnavailable
	}
	if transientRetentionPolicy(uint64(batchSize)) == nil { // #nosec G115 -- positivity checked immediately above.
		return ErrUnavailable
	}
	runID, err := canonicalid.Read(runIDValue)
	if err != nil {
		return ErrUnavailable
	}
	bound, err := bindTransientBatch(ctx, task.Pool, runID, int64(batchSize))
	if err != nil {
		return err
	}
	if bound <= 0 {
		return ErrUnavailable
	}
	policy := transientRetentionPolicy(uint64(bound)) // #nosec G115 -- positivity checked immediately above.
	if policy == nil {
		return ErrUnavailable
	}
	_, err = task.Service.Run(ctx, retention.RunInput{RunID: runIDValue, Class: retention.TransientAuthDeviceState, Policy: policy})
	return normalizeTaskUnavailable(err, retention.ErrUnavailable)
}

func bindTransientBatch(ctx context.Context, pool *pgxpool.Pool, runID uuid.UUID, batchSize int64) (int64, error) {
	var bound pgtype.Int8
	txCtx := obs.WithTransactionOperation(ctx, obs.TransactionMaintenanceTransientBindBatch)
	err := store.WithTx(txCtx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		id := pgconv.UUID(runID)
		if err := tx.QueryRow(ctx, `SELECT transient_batch_size FROM maintenance_domain_runs
WHERE run_id = $1 AND domain = 'transient' FOR UPDATE`, id).Scan(&bound); err != nil {
			return ErrUnavailable
		}
		if bound.Valid {
			return nil
		}
		queries := retentiondb.New(tx)
		// Wait for any in-flight same-run deletion to commit before looking
		// for evidence. An unbound run is not necessarily a new run.
		if err := queries.LockRetentionRun(ctx, runID.String()); err != nil {
			return ErrUnavailable
		}
		receipt, err := queries.GetRetentionMaintenanceReceipt(ctx, id)
		switch {
		case err == nil:
			if receipt.RetentionClass != string(retention.TransientAuthDeviceState) {
				return retention.ErrInvalidInput
			}
			var ok bool
			batchSize, ok = legacyTransientReceiptBatch(receipt.PolicyAuthorityRevision, receipt.PolicyAuthorityFingerprint)
			if !ok {
				return retention.ErrPolicyAuthorityDrift
			}
		case !errors.Is(err, pgx.ErrNoRows):
			return ErrUnavailable
		}
		if err := tx.QueryRow(ctx, `UPDATE maintenance_domain_runs SET transient_batch_size = $2
WHERE run_id = $1 RETURNING transient_batch_size`, id, batchSize).Scan(&bound); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if errors.Is(err, retention.ErrPolicyAuthorityDrift) || errors.Is(err, retention.ErrInvalidInput) {
		return 0, err
	}
	if err != nil || !bound.Valid {
		return 0, ErrUnavailable
	}
	return bound.Int64, nil
}

func legacyTransientReceiptBatch(revision int64, fingerprint []byte) (int64, bool) {
	if revision != 0 || len(fingerprint) != sha256.Size {
		return 0, false
	}
	const defaultBatch = limits.RetentionMaintenanceV1TransientMaintenanceBatchSize
	if retention.ValidStaticPolicyAuthority(retention.TransientAuthDeviceState, transientRetentionPolicy(defaultBatch), revision, fingerprint) {
		return int64(defaultBatch), true
	}
	// Before the environment override was retired, non-default batches were
	// legal. Recover one only if the same v1 window and a bounded batch prove
	// the stored fingerprint. Affected count is not the requested batch size.
	for candidate := limits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum; candidate <= limits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum; candidate++ {
		if candidate != defaultBatch && retention.ValidStaticPolicyAuthority(retention.TransientAuthDeviceState, transientRetentionPolicy(candidate), revision, fingerprint) {
			return int64(candidate), true // #nosec G115 -- bounded by the protocol maximum above.
		}
	}
	return 0, false
}

// RetentionClassesTask composes several retention classes under one named
// scheduler domain. Each class gets a deterministic child run ID derived from
// the scheduler run, so a crash between classes retries completed work by its
// existing receipt and resumes the unfinished class without a second delete.
type RetentionClassesTask struct {
	TaskDomain       Domain
	Service          retentionRunner
	PolicySource     retention.RuntimePolicySource
	ConfiguredPolicy ConfiguredRetentionPolicySource
}

// ConfiguredRetentionPolicySource supplies the immutable stated-policy
// snapshot that governs retention-domain pruning. Scheduler cadence and batch
// sizing remain with the legacy runtime policy until those controls migrate.
type ConfiguredRetentionPolicySource interface {
	BindRun(context.Context, pgx.Tx, string) error
	RunPolicy(context.Context, string) (retentionpolicy.Policy, error)
}

func (task RetentionClassesTask) Domain() Domain { return task.TaskDomain }

func (task RetentionClassesTask) BindClaim(ctx context.Context, tx pgx.Tx, runIDValue string) error {
	if task.Service == nil {
		return ErrUnavailable
	}
	if err := task.Service.BindMaintenanceRun(ctx, tx, runIDValue); err != nil {
		return ErrUnavailable
	}
	if task.ConfiguredPolicy != nil {
		if err := task.ConfiguredPolicy.BindRun(ctx, tx, runIDValue); err != nil {
			return ErrUnavailable
		}
	}
	return nil
}

func (task RetentionClassesTask) Run(ctx context.Context, runIDValue string, _ int) error {
	if task.Service == nil {
		return ErrUnavailable
	}
	if task.ConfiguredPolicy != nil {
		policy, err := task.ConfiguredPolicy.RunPolicy(ctx, runIDValue)
		if err != nil {
			return ErrUnavailable
		}
		snapshot, classes, err := configuredRetentionSelection(policy)
		if err != nil {
			return ErrUnavailable
		}
		parent, err := canonicalid.Read(runIDValue)
		if err != nil {
			return ErrUnavailable
		}
		for _, class := range classes {
			authority, err := retention.NewRevisionedPolicyAuthority(policy.Revision, class, snapshot)
			if err != nil {
				return ErrUnavailable
			}
			if err := task.drainClass(ctx, parent, class, snapshot, authority); err != nil {
				return err
			}
		}
		return nil
	}
	current, authority, err := task.Service.MaintenanceRunPolicy(ctx, runIDValue)
	if err != nil {
		return ErrUnavailable
	}
	policy, classes, _, err := runtimeRetentionSelection(current)
	if err != nil {
		return ErrUnavailable
	}
	parent, err := canonicalid.Read(runIDValue)
	if err != nil {
		return ErrUnavailable
	}
	for _, class := range classes {
		if err := task.drainClass(ctx, parent, class, policy, authority); err != nil {
			return err
		}
	}
	return nil
}

const retentionDrainPasses = 50

// drainPassRunID is the run id of one pass of a class. Health reads the last
// one by it.
func drainPassRunID(parent uuid.UUID, class retention.Class, pass int) uuid.UUID {
	name := string(class)
	if pass > 1 {
		name += "#" + strconv.Itoa(pass)
	}
	return uuid.NewSHA1(parent, []byte(name))
}

// Normalized history commits each nonempty relation separately, so even
// a short page may have a successor. The same rule drives backlog health.
func retentionNeedsAnotherPass(class retention.Class, affected, batch int64) bool {
	if class == retention.NormalizedInventoryHistory {
		return affected > 0
	}
	return affected >= batch
}

func (task RetentionClassesTask) drainClass(ctx context.Context, parent uuid.UUID, class retention.Class, policy retention.Policy, authority retention.PolicyAuthority) error {
	batch, ok := policy.BatchSize(class)
	if !ok || batch <= 0 {
		return ErrUnavailable
	}
	for pass := 1; pass <= retentionDrainPasses; pass++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		child := drainPassRunID(parent, class, pass)
		// Reserve a turn after three inventory passes so a large backlog
		// can't starve transition expiry. An empty reserved pass says
		// nothing about the rest of the class. Keep the usual child IDs
		// and pass limit so an interrupted drain replays its receipts.
		transitionsOnly := class == retention.NormalizedInventoryHistory && pass%4 == 0
		result, err := task.Service.Run(ctx, retention.RunInput{
			RunID: child.String(), Class: class, Policy: policy, Authority: authority, TransitionsOnly: transitionsOnly,
		})
		if err != nil {
			return normalizeTaskUnavailable(err, retention.ErrUnavailable)
		}
		// A page selects at most batch candidates, but classes that delete from
		// several relations report every row they removed, so a full page can
		// report more than batch. Status reports drain within the run
		// that pruned them, so they ask for no further page.
		if !transitionsOnly && !retentionNeedsAnotherPass(class, result.AffectedCount()-result.ReportCount(), int64(batch)) {
			break
		}
	}
	return nil
}

func configuredRetentionSelection(policy retentionpolicy.Policy) (retentionpolicy.Snapshot, []retention.Class, error) {
	snapshot, err := policy.Snapshot()
	if err != nil {
		return retentionpolicy.Snapshot{}, nil, ErrUnavailable
	}
	if _, bounded := snapshot.Window(retention.ADEMinimumRefusals); !bounded {
		return retentionpolicy.Snapshot{}, nil, ErrUnavailable
	}
	classes := make([]retention.Class, 0, 10)
	for _, class := range []retention.Class{
		retention.RawInventoryEvidence,
		retention.NormalizedInventoryHistory,
		retention.CommandAnalytics,
		retention.CommandOutput,
		retention.OperationDeliveryAttempts,
		retention.Operations,
		retention.AuditEvents,
		retention.EndpointLogDiagnostic,
		retention.EndpointLogAudit,
		retention.ADEMinimumRefusals,
	} {
		if _, bounded := snapshot.Window(class); bounded {
			classes = append(classes, class)
		}
	}
	return snapshot, classes, nil
}

// DynamicSchedule resolves cadence from the same immutable parent authority
// used by Run, so an Owner update racing a retry takes effect only when the
// scheduler creates and binds the next parent.
func (task RetentionClassesTask) DynamicSchedule(ctx context.Context, runIDValue string) (Schedule, error) {
	if task.Service == nil {
		return Schedule{}, ErrUnavailable
	}
	current, _, err := task.Service.MaintenanceRunPolicy(ctx, runIDValue)
	if err != nil {
		return Schedule{}, ErrUnavailable
	}
	_, _, schedule, err := runtimeRetentionSelection(current)
	if err != nil {
		return Schedule{}, ErrUnavailable
	}
	return schedule, nil
}

type retentionRunner interface {
	Run(context.Context, retention.RunInput) (retention.Result, error)
	BindMaintenanceRun(context.Context, pgx.Tx, string) error
	MaintenanceRunPolicy(context.Context, string) (retention.RuntimePolicy, retention.PolicyAuthority, error)
}

func runtimeRetentionSelection(current retention.RuntimePolicy) (retention.Policy, []retention.Class, Schedule, error) {
	if current.Revision == 0 {
		return nil, nil, Schedule{}, ErrUnavailable
	}
	configuration := RetentionConfiguration{
		RawEvidenceDays:      current.RawEvidenceRetentionDays,
		CompactedHistoryDays: current.HistoryRetentionDays,
	}
	policy, err := NewRetentionPolicyWithBatches(
		configuration,
		current.MaintenanceBatchSize,
		limits.RetentionMaintenanceV1TransientMaintenanceBatchSize,
	)
	if err != nil {
		return nil, nil, Schedule{}, ErrUnavailable
	}
	classes, err := RetentionClasses(configuration)
	if err != nil {
		return nil, nil, Schedule{}, ErrUnavailable
	}
	cadence, ok := maintenanceCadence(current.MaintenanceCadenceSeconds)
	if !ok {
		return nil, nil, Schedule{}, ErrUnavailable
	}
	batchSize, ok := maintenanceBatchSize(current.MaintenanceBatchSize)
	if !ok {
		return nil, nil, Schedule{}, ErrUnavailable
	}
	return policy, classes, Schedule{Domain: DomainRetention, Cadence: cadence, BatchSize: batchSize}, nil
}

// QuotaPruningTask adapts the quota domain's receipt-backed durable cursor.
type QuotaPruningTask struct {
	Controller *quota.Controller
	Pool       *pgxpool.Pool
}

func (task QuotaPruningTask) Domain() Domain { return DomainQuota }

func (task QuotaPruningTask) Run(ctx context.Context, runID string, batchSize int) error {
	if task.Controller == nil || task.Pool == nil {
		return ErrUnavailable
	}
	_, err := task.Controller.RunResolvedIdentityPruning(ctx, task.Pool, runID, batchSize)
	return normalizeTaskUnavailable(err, quota.ErrUnavailable)
}

func normalizeTaskUnavailable(err, unavailable error) error {
	if err != nil && errors.Is(err, unavailable) {
		return ErrUnavailable
	}
	return err
}
