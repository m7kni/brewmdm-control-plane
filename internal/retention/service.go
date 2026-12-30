// Package retention deletes retention-bounded material without mutating the
// durable records that describe it.
package retention

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	email "github.com/m7kni/brewmdm-protocol/go/email"
	endpointlogs "github.com/m7kni/brewmdm-protocol/go/endpointlogstream"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalytics"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/retentioncontract"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/retentiondb"
)

var (
	ErrInvalidInput         = errors.New("retention input is invalid")
	ErrInvalidPolicy        = errors.New("retention policy is invalid")
	ErrPolicyAuthorityDrift = errors.New("retention policy authority drifted")
	ErrUnsupportedClass     = errors.New("retention class is not yet backed by a deletable relation")
	ErrUnavailable          = errors.New("retention is unavailable")
)

// Class identifies a retention class. A class is distinct from a database
// relation: this preserves the boundary between raw payloads, command output,
// normalized history/audit, and short-lived authority artifacts.
type Class = retentioncontract.Class

const (
	RawInventoryEvidence       = retentioncontract.RawInventoryEvidence
	CommandOutput              = retentioncontract.CommandOutput
	NormalizedInventoryHistory = retentioncontract.NormalizedInventoryHistory
	AuditEvents                = retentioncontract.AuditEvents
	TransientAuthDeviceState   = retentioncontract.TransientAuthDeviceState
	OperationDeliveryAttempts  = retentioncontract.OperationDeliveryAttempts
	Operations                 = retentioncontract.Operations
	CommandAnalytics           = retentioncontract.CommandAnalytics
	EndpointLogDiagnostic      = retentioncontract.EndpointLogDiagnostic
	EndpointLogAudit           = retentioncontract.EndpointLogAudit
	ADEMinimumRefusals         = retentioncontract.ADEMinimumRefusals
)

const deviceSessionReceiptRetentionWindow = 7 * 24 * time.Hour

// Policy is the seam for generated, validated retention limits. This package
// supplies no window or batch default: the published *-limits.v1.json policy
// must be adapted by the integration owner before a scheduler is mounted.
type Policy interface {
	Window(Class) (time.Duration, bool)
	BatchSize(Class) (int, bool)
}

type RunInput struct {
	RunID     string
	Class     Class
	Policy    Policy
	Authority PolicyAuthority
	// TransitionsOnly reserves a normalized history batch for the
	// dedicated advisory window while inventory work is still pending.
	TransitionsOnly bool
}

// PolicyAuthority is an opaque fingerprint of the complete revisioned policy
// snapshot bound to a durable maintenance parent. Callers can pass its zero
// value only for fixed, unrevisioned tasks; revisioned values are minted by
// MaintenanceRunPolicy after database validation.
type PolicyAuthority struct {
	revision    uint64
	fingerprint [sha256.Size]byte
	policy      RuntimePolicy
}

func (authority PolicyAuthority) Revision() uint64 { return authority.revision }

// ValidRevisionedPolicyAuthority checks a child receipt against its bound
// configured class selection, independently of mutable singleton policy.
func ValidRevisionedPolicyAuthority(revision uint64, class Class, policy Policy, storedRevision int64, fingerprint []byte) bool {
	authority, err := NewRevisionedPolicyAuthority(revision, class, policy)
	return err == nil && storedRevision > 0 && uint64(storedRevision) == revision && equalAuthorityFingerprint(fingerprint, authority.fingerprint)
}

// NewRevisionedPolicyAuthority binds one class receipt to a revisioned policy
// snapshot owned by a caller. The retention service only needs the class's
// validated window and batch; the caller keeps the complete snapshot durable
// for retry and inspection.
func NewRevisionedPolicyAuthority(revision uint64, class Class, policy Policy) (PolicyAuthority, error) {
	if revision == 0 || revision > math.MaxInt64 || policy == nil {
		return PolicyAuthority{}, ErrInvalidInput
	}
	window, windowOK := policy.Window(class)
	batchSize, batchOK := policy.BatchSize(class)
	_, validBatchSize := retentionBatchSize(batchSize)
	if !windowOK || !batchOK || window <= 0 || !validBatchSize {
		return PolicyAuthority{}, ErrInvalidInput
	}
	return PolicyAuthority{revision: revision, fingerprint: revisionedPolicyAuthorityFingerprint(revision, class, window, batchSize)}, nil
}

// ValidStaticPolicyAuthority verifies the closed receipt authority produced
// for a fixed, unrevisioned maintenance policy without exposing its digest
// material to callers.
func ValidStaticPolicyAuthority(class Class, policy Policy, revision int64, fingerprint []byte) bool {
	if policy == nil || revision != 0 {
		return false
	}
	window, windowOK := policy.Window(class)
	batchSize, batchOK := policy.BatchSize(class)
	if !windowOK || !batchOK || window <= 0 || batchSize <= 0 {
		return false
	}
	return equalAuthorityFingerprint(fingerprint, staticPolicyAuthorityFingerprint(class, window, batchSize))
}

// ValidRuntimePolicyAuthority verifies a revisioned receipt authority against
// the complete policy snapshot stored on its scheduler parent.
func ValidRuntimePolicyAuthority(policy RuntimePolicy, revision int64, fingerprint []byte) bool {
	if revision <= 0 || uint64(revision) != policy.Revision || !validRuntimePolicy(policy) {
		return false
	}
	return equalAuthorityFingerprint(fingerprint, runtimePolicyAuthority(policy).fingerprint)
}

// AuditRecord contains only a receipt identity, class, timestamps and an
// affected-row count. It intentionally cannot carry a raw payload or
// inventory facts; affected rows include physical deletes and redactions.
type AuditRecord = retentioncontract.AuditRecord

// Appender binds deletion evidence to the same transaction as the deletion.
// The audit package implements it with RetentionMaintenanceAppender.
type Appender = retentioncontract.Appender

type Result struct {
	runID         string
	class         Class
	cutoffAt      time.Time
	affectedCount int64
	// reportCount is the part of affectedCount that pruned status reports.
	reportCount int64
	completedAt time.Time
}

func (result Result) RunID() string          { return result.runID }
func (result Result) Class() Class           { return result.class }
func (result Result) CutoffAt() time.Time    { return result.cutoffAt }
func (result Result) AffectedCount() int64   { return result.affectedCount }
func (result Result) CompletedAt() time.Time { return result.completedAt }

// ReportCount is the part of AffectedCount that pruned status reports. It is
// zero on a result read back from a receipt.
func (result Result) ReportCount() int64 { return result.reportCount }

type Service struct {
	pool      *pgxpool.Pool
	appender  Appender
	transient atomic.Pointer[transientBacklog]
}

// SweepFindingTransitions applies the dedicated transition-retention policy.
// It intentionally does not use the mutable finding-history window: transition
// evidence can outlive the finding snapshots from which it was derived.
func (service *Service) SweepFindingTransitions(ctx context.Context, batchSize int) (time.Time, int64, error) {
	if service == nil || service.pool == nil || ctx == nil || batchSize <= 0 {
		return time.Time{}, 0, ErrInvalidInput
	}
	var cutoff time.Time
	var affected int64
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		cutoff, affected, err = sweepFindingTransitions(ctx, tx, batchSize)
		return err
	})
	if err != nil {
		return time.Time{}, 0, err
	}
	return cutoff, affected, nil
}

func sweepFindingTransitions(ctx context.Context, tx pgx.Tx, batchSize int) (time.Time, int64, error) {
	if tx == nil || batchSize <= 0 {
		return time.Time{}, 0, ErrInvalidInput
	}
	var relation *string
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.advisory_finding_transition_retention')`).Scan(&relation); err != nil {
		return time.Time{}, 0, ErrUnavailable
	}
	if relation == nil {
		return time.Time{}, 0, nil
	}
	var days int64
	err := tx.QueryRow(ctx, `SELECT retention_days FROM advisory_finding_transition_retention WHERE id`).Scan(&days)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, 0, nil
	}
	if err != nil || days < 0 {
		return time.Time{}, 0, ErrUnavailable
	}
	if days == 0 {
		return time.Time{}, 0, nil
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return time.Time{}, 0, ErrUnavailable
	}
	cutoff := now.UTC().AddDate(0, 0, -int(days))
	var affected int64
	if err := tx.QueryRow(ctx, `SELECT sweep_advisory_finding_transitions($1, $2)`, cutoff, batchSize).Scan(&affected); err != nil || affected < 0 {
		return time.Time{}, 0, ErrUnavailable
	}
	return cutoff, affected, nil
}

func NewService(pool *pgxpool.Pool, appender Appender) *Service {
	return &Service{pool: pool, appender: appender}
}

// BindMaintenanceRun snapshots the authoritative runtime policy in the same
// transaction that first claims a retention parent run. A retry validates and
// reuses the existing snapshot; it never samples the mutable singleton again.
func (service *Service) BindMaintenanceRun(ctx context.Context, tx pgx.Tx, runIDValue string) error {
	if service == nil || service.pool == nil || tx == nil {
		return ErrUnavailable
	}
	runID, err := parseID(runIDValue)
	if err != nil {
		return ErrInvalidInput
	}
	queries := retentiondb.New(tx)
	bound, err := queries.LockMaintenanceRetentionRun(ctx, pgconv.UUID(runID))
	if err != nil || bound.Domain != "retention" {
		return ErrUnavailable
	}
	if _, _, ok := maintenancePolicyAuthority(
		bound.RetentionPolicyRevision,
		bound.RetentionRawEvidenceDays,
		bound.RetentionHistoryDays,
		bound.RetentionCadenceSeconds,
		bound.RetentionBatchSize,
		bound.RetentionPolicyFingerprint,
	); ok {
		return nil
	}
	if bound.RetentionPolicyRevision.Valid || bound.RetentionRawEvidenceDays.Valid || bound.RetentionHistoryDays.Valid ||
		bound.RetentionCadenceSeconds.Valid || bound.RetentionBatchSize.Valid || len(bound.RetentionPolicyFingerprint) != 0 {
		return ErrUnavailable
	}
	current, err := queries.LockRetentionRuntimePolicy(ctx)
	if err != nil {
		return ErrUnavailable
	}
	policy, ok := runtimePolicyFromDatabase(
		current.RawEvidenceRetentionDays,
		current.HistoryRetentionDays,
		current.MaintenanceCadenceSeconds,
		current.MaintenanceBatchSize,
		current.Revision,
	)
	if !ok {
		return ErrUnavailable
	}
	authority := runtimePolicyAuthority(policy)
	stored, err := queries.BindMaintenanceRetentionRun(ctx, retentiondb.BindMaintenanceRetentionRunParams{
		RetentionPolicyRevision:    policyInt8(policy.Revision),
		RetentionRawEvidenceDays:   policyInt8(policy.RawEvidenceRetentionDays),
		RetentionHistoryDays:       policyInt8(policy.HistoryRetentionDays),
		RetentionCadenceSeconds:    policyInt8(policy.MaintenanceCadenceSeconds),
		RetentionBatchSize:         policyInt8(policy.MaintenanceBatchSize),
		RetentionPolicyFingerprint: authority.fingerprint[:],
		RunID:                      pgconv.UUID(runID),
	})
	if err != nil {
		return ErrUnavailable
	}
	storedPolicy, storedAuthority, ok := maintenancePolicyAuthority(
		stored.RetentionPolicyRevision,
		stored.RetentionRawEvidenceDays,
		stored.RetentionHistoryDays,
		stored.RetentionCadenceSeconds,
		stored.RetentionBatchSize,
		stored.RetentionPolicyFingerprint,
	)
	if !ok || storedPolicy != policy || storedAuthority != authority {
		return ErrUnavailable
	}
	return nil
}

// MaintenanceRunPolicy reads and validates the immutable authority bound to a
// retention parent. Both task execution and completion cadence use this value.
func (service *Service) MaintenanceRunPolicy(ctx context.Context, runIDValue string) (RuntimePolicy, PolicyAuthority, error) {
	if service == nil || service.pool == nil {
		return RuntimePolicy{}, PolicyAuthority{}, ErrUnavailable
	}
	runID, err := parseID(runIDValue)
	if err != nil {
		return RuntimePolicy{}, PolicyAuthority{}, ErrInvalidInput
	}
	row, err := retentiondb.New(service.pool).GetMaintenanceRetentionRunPolicy(ctx, pgconv.UUID(runID))
	if err != nil {
		return RuntimePolicy{}, PolicyAuthority{}, ErrUnavailable
	}
	policy, authority, ok := maintenancePolicyAuthority(
		row.RetentionPolicyRevision,
		row.RetentionRawEvidenceDays,
		row.RetentionHistoryDays,
		row.RetentionCadenceSeconds,
		row.RetentionBatchSize,
		row.RetentionPolicyFingerprint,
	)
	if !ok {
		return RuntimePolicy{}, PolicyAuthority{}, ErrUnavailable
	}
	return policy, authority, nil
}

// Lookup reads one durable deletion receipt without selecting or deleting a
// batch. It is deliberately independent of the audit appender so an owner can
// read completed retention evidence after the worker has finished.
func (service *Service) Lookup(ctx context.Context, runIDValue string) (Result, bool, error) {
	if service == nil || service.pool == nil {
		return Result{}, false, ErrUnavailable
	}
	runID, err := parseID(runIDValue)
	if err != nil {
		return Result{}, false, ErrInvalidInput
	}
	receipt, err := retentiondb.New(service.pool).GetRetentionMaintenanceReceipt(ctx, pgconv.UUID(runID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Result{}, false, nil
	}
	if err != nil {
		return Result{}, false, ErrUnavailable
	}
	result, err := resultFromReceipt(receipt)
	if err != nil {
		return Result{}, false, ErrUnavailable
	}
	return result, true, nil
}

// Run processes one idempotent retention batch.
func (service *Service) Run(ctx context.Context, input RunInput) (Result, error) {
	if service == nil || service.pool == nil || service.appender == nil || input.Policy == nil {
		return Result{}, ErrUnavailable
	}
	runID, err := parseID(input.RunID)
	if err != nil {
		return Result{}, ErrInvalidInput
	}
	if !implementedClass(input.Class) {
		return Result{}, ErrUnsupportedClass
	}
	if input.TransitionsOnly && input.Class != NormalizedInventoryHistory {
		return Result{}, ErrInvalidInput
	}
	window, ok := input.Policy.Window(input.Class)
	if !ok || window <= 0 {
		return Result{}, ErrInvalidPolicy
	}
	batchSize, ok := input.Policy.BatchSize(input.Class)
	batchSize32, validBatchSize := retentionBatchSize(batchSize)
	if !ok || !validBatchSize {
		return Result{}, ErrInvalidPolicy
	}
	// This execution class is authorised only by a scheduler-bound configured
	// policy, never a static transient duration or legacy runtime authority.
	if input.Class == ADEMinimumRefusals && (input.Authority.revision == 0 || validRuntimePolicy(input.Authority.policy)) {
		return Result{}, ErrInvalidPolicy
	}
	authority, err := normalizedPolicyAuthority(input.Authority, input.Class, window, batchSize)
	if err != nil {
		return Result{}, err
	}

	var result Result
	var sweepReports bool
	var previous, next *transientBacklog
	var txOptions pgx.TxOptions
	if input.Class == TransientAuthDeviceState {
		// Browser-session deletion must recheck author references with a fresh
		// snapshot after locking the candidates, regardless of the pool default.
		txOptions.IsoLevel = pgx.ReadCommitted
	}
	err = store.WithTx(ctx, service.pool, txOptions, func(tx pgx.Tx) error {
		queries := retentiondb.New(tx)
		// The advisory lock serializes same-run retries before either can choose a
		// different SKIP LOCKED batch. Hash collisions only serialize unrelated
		// runs; they cannot make a deletion unsafe.
		if err := queries.LockRetentionRun(ctx, runID.String()); err != nil {
			return fmt.Errorf("lock retention run: %w", ErrUnavailable)
		}
		existing, err := queries.GetRetentionMaintenanceReceipt(ctx, pgconv.UUID(runID))
		if err == nil {
			existingResult, err := resultFromReceipt(existing)
			if err != nil {
				return fmt.Errorf("read retention receipt: %w", ErrUnavailable)
			}
			if existingResult.class != input.Class {
				return ErrInvalidInput
			}
			if existing.PolicyAuthorityRevision != int64(authority.revision) || // #nosec G115 -- normalizedPolicyAuthority rejects revisions above MaxInt64.
				!equalAuthorityFingerprint(existing.PolicyAuthorityFingerprint, authority.fingerprint) {
				return ErrPolicyAuthorityDrift
			}
			result = existingResult
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("read retention receipt: %w", ErrUnavailable)
		}

		// Class serialization keeps selection and deletion bounded without granting
		// UPDATE merely to take PostgreSQL row locks on immutable evidence. A waiter
		// derives its cutoff only once it can actually begin eligibility work.
		if input.Class == ADEMinimumRefusals {
			// Same refusal-local nonblocking lock as the recorder. Sampling time
			// below happens only after acquisition; no mutable policy is read.
			var acquired bool
			if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('brewmdm.ade-minimum-refusals/v1',0))`).Scan(&acquired); err != nil || !acquired {
				return ErrUnavailable
			}
		} else if err := queries.LockRetentionClass(ctx, string(input.Class)); err != nil {
			return fmt.Errorf("lock retention class: %w", ErrUnavailable)
		}
		nowValue, err := queries.RetentionDatabaseNow(ctx)
		if err != nil {
			return fmt.Errorf("read retention time: %w", ErrUnavailable)
		}
		now, err := fromPGTimestamp(nowValue)
		if err != nil {
			return fmt.Errorf("read retention time: %w", ErrUnavailable)
		}
		cutoff := now.Add(-window)
		var affectedCount int64
		if input.Class == TransientAuthDeviceState {
			previous = service.transient.Load()
			next = &transientBacklog{}
			affectedCount, err = deleteTransientState(ctx, tx, queries, pgconv.Timestamptz(cutoff.UTC()), pgconv.Timestamptz(now.Add(-deviceSessionReceiptRetentionWindow).UTC()), now, batchSize32, previous, next)
		} else if !input.TransitionsOnly {
			affectedCount, err = deleteClass(ctx, tx, queries, input.Class, cutoff, batchSize32)
		}
		if err != nil {
			return err
		}
		if input.Class == RawInventoryEvidence && affectedCount < int64(batchSize32) {
			present, err := availabilityRetentionPresent(ctx, tx)
			if err != nil {
				return err
			}
			if present {
				var removed int64
				if err := tx.QueryRow(ctx, `SELECT public.prune_availability_baselines($1,$2)`, cutoff, int64(batchSize32)-affectedCount).Scan(&removed); err != nil {
					return fmt.Errorf("prune availability snapshots: %w", ErrUnavailable)
				}
				affectedCount += removed
			}
		}
		classAffectedCount := affectedCount
		var transitionCutoff time.Time
		var transitionAffected int64
		// A package-change deletion holds the upload lock until commit.
		// Sweep and publish transitions in their own receipted pass.
		if input.Class == NormalizedInventoryHistory && affectedCount == 0 {
			transitionCutoff, transitionAffected, err = sweepFindingTransitions(ctx, tx, batchSize)
			if err != nil {
				return err
			}
			affectedCount = transitionAffected
		}
		var scriptWork scriptWorkSweep
		if input.Class == CommandOutput {
			if scriptWork, err = sweepScriptWork(ctx, tx, now, int64(batchSize32)-affectedCount); err != nil {
				return err
			}
			affectedCount += scriptWork.runs + scriptWork.documents
		}
		completedAtValue, err := queries.RetentionDatabaseNow(ctx)
		if err != nil {
			return fmt.Errorf("read retention completion time: %w", ErrUnavailable)
		}
		completedAt, err := fromPGTimestamp(completedAtValue)
		if err != nil {
			return fmt.Errorf("read retention completion time: %w", ErrUnavailable)
		}
		candidate := Result{runID: runID.String(), class: input.Class, cutoffAt: cutoff.UTC(), affectedCount: affectedCount, completedAt: completedAt}
		// A zero-row sweep is liveness state, not an auditable act. The receipt
		// below remains the maintenance-health read-back; only a run that
		// physically removes or redacts rows enters the security audit log.
		if classAffectedCount > 0 {
			if err := service.appender.AppendRetentionMaintenance(ctx, tx, AuditRecord{
				RunID: candidate.runID, Class: candidate.class, CutoffAt: candidate.cutoffAt,
				AffectedCount: classAffectedCount, CompletedAt: candidate.completedAt,
			}); err != nil {
				return fmt.Errorf("append retention audit: %w", ErrUnavailable)
			}
		}
		if transitionAffected > 0 {
			if err := service.appender.AppendRetentionMaintenance(ctx, tx, AuditRecord{
				RunID: candidate.runID, Class: candidate.class, CutoffAt: transitionCutoff,
				AffectedCount: transitionAffected, CompletedAt: candidate.completedAt,
			}); err != nil {
				return fmt.Errorf("append transition retention audit: %w", ErrUnavailable)
			}
		}
		for _, part := range []struct {
			cutoff   time.Time
			affected int64
		}{{scriptWork.runCutoff, scriptWork.runs}, {scriptWork.documentCutoff, scriptWork.documents}} {
			if part.affected == 0 {
				continue
			}
			if err := service.appender.AppendRetentionMaintenance(ctx, tx, AuditRecord{
				RunID: candidate.runID, Class: candidate.class, CutoffAt: part.cutoff,
				AffectedCount: part.affected, CompletedAt: candidate.completedAt,
			}); err != nil {
				return fmt.Errorf("append script work retention audit: %w", ErrUnavailable)
			}
		}
		if _, err := queries.InsertRetentionMaintenanceReceipt(ctx, retentiondb.InsertRetentionMaintenanceReceiptParams{
			RunID:                      pgconv.UUID(runID),
			RetentionClass:             string(input.Class),
			PolicyAuthorityRevision:    int64(authority.revision), // #nosec G115 -- revisioned authorities originate from a validated MaxInt64 runtime policy.
			PolicyAuthorityFingerprint: authority.fingerprint[:],
			CutoffAt:                   pgconv.Timestamptz(candidate.cutoffAt.UTC()),
			AffectedCount:              candidate.affectedCount,
			CompletedAt:                pgconv.Timestamptz(candidate.completedAt.UTC()),
		}); err != nil {
			return fmt.Errorf("record retention receipt: %w", ErrUnavailable)
		}
		result = candidate
		sweepReports = input.Class == RawInventoryEvidence
		return nil
	})
	if err == nil && next != nil {
		service.transient.CompareAndSwap(previous, next)
	}
	if err == nil && sweepReports {
		result.reportCount, err = service.drainStatusReports(ctx, result, int64(batchSize32))
		result.affectedCount += result.reportCount
	}
	if err != nil {
		if errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrInvalidPolicy) || errors.Is(err, ErrPolicyAuthorityDrift) || errors.Is(err, ErrUnsupportedClass) {
			return Result{}, err
		}
		return Result{}, ErrUnavailable
	}
	return result, nil
}

// drainStatusReports prunes status reports after the raw evidence run has
// committed, one bounded batch to a transaction, until it reaches the cutoff or
// has had its time. A failure keeps the run's inventory removals and the
// batches already committed. The run's receipt counts the inventory payloads
// only, and only the call that recorded it sweeps.
func (service *Service) drainStatusReports(ctx context.Context, run Result, batch int64) (int64, error) {
	started := time.Now()
	size := min(batch, statusReportsPerBatch)
	after := &statusReportCursor{}
	var total int64
	for after != nil {
		var expired []statusReport
		if err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			var err error
			expired, after, err = expiredStatusReports(ctx, tx, run.cutoffAt, *after, size*statusReportBatchesInPage)
			return err
		}); err != nil {
			return total, err
		}
		for reports := range slices.Chunk(expired, int(size)) {
			pruned, err := service.pruneStatusReportBatch(ctx, run, reports)
			total += pruned
			if err != nil || time.Since(started) >= statusReportDrainTime {
				return total, err
			}
		}
		if time.Since(started) >= statusReportDrainTime {
			return total, nil
		}
	}
	return total, nil
}

// pruneStatusReportBatch commits one batch with its own audit entry.
func (service *Service) pruneStatusReportBatch(ctx context.Context, run Result, reports []statusReport) (int64, error) {
	var pruned int64
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		var err error
		if pruned, err = pruneStatusReports(ctx, tx, run.cutoffAt, reports); err != nil || pruned == 0 {
			return err
		}
		completedAtValue, err := retentiondb.New(tx).RetentionDatabaseNow(ctx)
		if err != nil {
			return fmt.Errorf("read retention completion time: %w", ErrUnavailable)
		}
		completedAt, err := fromPGTimestamp(completedAtValue)
		if err != nil {
			return fmt.Errorf("read retention completion time: %w", ErrUnavailable)
		}
		if err := service.appender.AppendRetentionMaintenance(ctx, tx, AuditRecord{
			RunID: run.runID, Class: run.class, CutoffAt: run.cutoffAt, AffectedCount: pruned, CompletedAt: completedAt,
		}); err != nil {
			return fmt.Errorf("append status report retention audit: %w", ErrUnavailable)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return pruned, nil
}

func normalizedPolicyAuthority(authority PolicyAuthority, class Class, window time.Duration, batchSize int) (PolicyAuthority, error) {
	if authority.revision == 0 {
		if authority.fingerprint != ([sha256.Size]byte{}) {
			return PolicyAuthority{}, ErrInvalidInput
		}
		return PolicyAuthority{fingerprint: staticPolicyAuthorityFingerprint(class, window, batchSize)}, nil
	}
	if authority.revision > math.MaxInt64 || authority.fingerprint == ([sha256.Size]byte{}) {
		return PolicyAuthority{}, ErrInvalidInput
	}
	if !validRuntimePolicy(authority.policy) {
		if authority.fingerprint != revisionedPolicyAuthorityFingerprint(authority.revision, class, window, batchSize) {
			return PolicyAuthority{}, ErrPolicyAuthorityDrift
		}
		return authority, nil
	}
	expectedAuthority := runtimePolicyAuthority(authority.policy)
	if expectedAuthority != authority {
		return PolicyAuthority{}, ErrInvalidInput
	}
	expectedWindow, expectedBatch, ok := revisionedClassPolicy(authority.policy, class)
	if !ok || expectedWindow != window || expectedBatch != batchSize {
		return PolicyAuthority{}, ErrPolicyAuthorityDrift
	}
	return authority, nil
}

func revisionedPolicyAuthorityFingerprint(revision uint64, class Class, window time.Duration, batchSize int) [sha256.Size]byte {
	material := make([]byte, 0, len("brewmdm.retention-revisioned-policy-authority/v1")+1+8+len(class)+8+8)
	material = append(material, "brewmdm.retention-revisioned-policy-authority/v1"...)
	material = append(material, 0)
	values := make([]byte, 24)
	binary.BigEndian.PutUint64(values[0:8], revision)
	binary.BigEndian.PutUint64(values[8:16], uint64(window))     // #nosec G115 -- callers validate a positive duration before authority construction.
	binary.BigEndian.PutUint64(values[16:24], uint64(batchSize)) // #nosec G115 -- callers validate a positive batch before authority construction.
	material = append(material, values...)
	material = append(material, string(class)...)
	return sha256.Sum256(material)
}

func revisionedClassPolicy(policy RuntimePolicy, class Class) (time.Duration, int, bool) {
	if policy.MaintenanceBatchSize == 0 || policy.MaintenanceBatchSize > uint64(^uint(0)>>1) {
		return 0, 0, false
	}
	batchSize := int(policy.MaintenanceBatchSize) // #nosec G115 -- the platform MaxInt check above bounds the conversion.
	switch class {
	case EndpointLogDiagnostic:
		window, ok := retentionSecondsDuration(endpointlogs.EndpointLogStreamV1DiagnosticRetentionSeconds)
		return window, batchSize, ok
	case EndpointLogAudit:
		window, ok := retentionSecondsDuration(endpointlogs.EndpointLogStreamV1AuditRetentionSeconds)
		return window, batchSize, ok
	case CommandOutput:
		window, ok := retentionSecondsDuration(email.EmailV1DeliveryOutputRetentionSeconds)
		return window, batchSize, ok
	case OperationDeliveryAttempts:
		window, ok := retentionSecondsDuration(email.EmailV1DeliveryAttemptRetentionSeconds)
		return window, batchSize, ok
	case Operations:
		window, ok := retentionSecondsDuration(email.EmailV1OperationRetentionSeconds)
		return window, batchSize, ok
	case AuditEvents:
		window, ok := retentionSecondsDuration(email.EmailV1AuditRetentionSeconds)
		return window, batchSize, ok
	}
	var days uint64
	switch class {
	case RawInventoryEvidence:
		days = policy.RawEvidenceRetentionDays
	case NormalizedInventoryHistory, CommandAnalytics:
		days = policy.HistoryRetentionDays
	default:
		return 0, 0, false
	}
	day := uint64(24 * time.Hour) // #nosec G115 -- time.Hour is a positive compile-time duration.
	if days == 0 || days > math.MaxInt64/day {
		return 0, 0, false
	}
	window := time.Duration(days * day) // #nosec G115 -- the MaxInt64 quotient check above bounds the product.
	return window, batchSize, true
}

func retentionSecondsDuration(seconds uint64) (time.Duration, bool) {
	if seconds == 0 || seconds > uint64(math.MaxInt64/int64(time.Second)) {
		return 0, false
	}
	return time.Duration(seconds) * time.Second, true // #nosec G115 -- quotient check bounds the conversion.
}

func runtimePolicyAuthority(policy RuntimePolicy) PolicyAuthority {
	material := make([]byte, 0, len("brewmdm.retention-runtime-policy-authority/v1")+1+40)
	material = append(material, "brewmdm.retention-runtime-policy-authority/v1"...)
	material = append(material, 0)
	values := make([]byte, 40)
	binary.BigEndian.PutUint64(values[0:8], policy.Revision)
	binary.BigEndian.PutUint64(values[8:16], policy.RawEvidenceRetentionDays)
	binary.BigEndian.PutUint64(values[16:24], policy.HistoryRetentionDays)
	binary.BigEndian.PutUint64(values[24:32], policy.MaintenanceCadenceSeconds)
	binary.BigEndian.PutUint64(values[32:40], policy.MaintenanceBatchSize)
	material = append(material, values...)
	return PolicyAuthority{revision: policy.Revision, fingerprint: sha256.Sum256(material), policy: policy}
}

func maintenancePolicyAuthority(revision, rawDays, historyDays, cadenceSeconds, batchSize pgtype.Int8, fingerprint []byte) (RuntimePolicy, PolicyAuthority, bool) {
	if !revision.Valid || !rawDays.Valid || !historyDays.Valid || !cadenceSeconds.Valid || !batchSize.Valid || len(fingerprint) != sha256.Size {
		return RuntimePolicy{}, PolicyAuthority{}, false
	}
	policy, ok := runtimePolicyFromDatabase(rawDays.Int64, historyDays.Int64, cadenceSeconds.Int64, batchSize.Int64, revision.Int64)
	if !ok {
		return RuntimePolicy{}, PolicyAuthority{}, false
	}
	authority := runtimePolicyAuthority(policy)
	if !equalAuthorityFingerprint(fingerprint, authority.fingerprint) {
		return RuntimePolicy{}, PolicyAuthority{}, false
	}
	return policy, authority, true
}

func policyInt8(value uint64) pgtype.Int8 {
	return pgtype.Int8{Int64: int64(value), Valid: true} // #nosec G115 -- caller passes a protocol-validated MaxInt64 runtime policy.
}

func staticPolicyAuthorityFingerprint(class Class, window time.Duration, batchSize int) [sha256.Size]byte {
	material := make([]byte, 0, len(class)+1+16)
	material = append(material, "brewmdm.retention-static-policy-authority/v1"...)
	material = append(material, 0)
	material = append(material, class...)
	material = append(material, 0)
	values := make([]byte, 16)
	binary.BigEndian.PutUint64(values[:8], uint64(window))    // #nosec G115 -- Run rejects non-positive windows before authority construction.
	binary.BigEndian.PutUint64(values[8:], uint64(batchSize)) // #nosec G115 -- Run validates a positive MaxInt32 batch before authority construction.
	material = append(material, values...)
	return sha256.Sum256(material)
}

func equalAuthorityFingerprint(stored []byte, expected [sha256.Size]byte) bool {
	if len(stored) != len(expected) {
		return false
	}
	var actual [sha256.Size]byte
	copy(actual[:], stored)
	return actual == expected
}

func implementedClass(class Class) bool {
	switch class {
	case RawInventoryEvidence, NormalizedInventoryHistory, AuditEvents, TransientAuthDeviceState, CommandOutput, OperationDeliveryAttempts, Operations, CommandAnalytics, EndpointLogDiagnostic, EndpointLogAudit, ADEMinimumRefusals:
		return true
	default:
		return false
	}
}

// Upgrade proofs also exercise the job on predecessor schemas.
func availabilityRetentionPresent(ctx context.Context, tx pgx.Tx) (bool, error) {
	var present bool
	if err := tx.QueryRow(ctx, `SELECT to_regprocedure('public.expired_availability_baselines(timestamptz)') IS NOT NULL`).Scan(&present); err != nil {
		return false, ErrUnavailable
	}
	return present, nil
}

func deleteClass(ctx context.Context, tx pgx.Tx, queries *retentiondb.Queries, class Class, cutoff time.Time, batchSize int32) (int64, error) {
	var affectedCount int64
	cutoffAt := pgconv.Timestamptz(cutoff.UTC())
	switch class {
	case ADEMinimumRefusals:
		command, err := tx.Exec(ctx, `DELETE FROM mdm_ade_minimum_refusal_slots WHERE reason IN (SELECT reason FROM mdm_ade_minimum_refusal_slots WHERE received_at <= $1 ORDER BY received_at, reason LIMIT $2)`, cutoff.UTC(), batchSize)
		if err != nil {
			return 0, ErrUnavailable
		}
		return command.RowsAffected(), nil
	case EndpointLogDiagnostic:
		return deleteEndpointLogBatches(ctx, tx, "diagnostic", cutoff, batchSize)
	case EndpointLogAudit:
		affectedCount, err := queries.DeleteExpiredEndpointLogAuditEvents(ctx, retentiondb.DeleteExpiredEndpointLogAuditEventsParams{CutoffAt: cutoffAt, BatchSize: batchSize})
		if err != nil {
			return 0, fmt.Errorf("delete expired endpoint log audit events: %w", ErrUnavailable)
		}
		return affectedCount, nil
	case RawInventoryEvidence:
		// Discovery intentionally takes no payload lock. The caller already holds
		// the raw-class lock; each selected payload is then serialized solely
		// through inventory's device -> head order.
		for affectedCount < int64(batchSize) {
			payload, err := queries.SelectNextExpiredRawInventoryEvidencePayload(ctx, cutoffAt)
			if errors.Is(err, pgx.ErrNoRows) {
				return affectedCount, nil
			}
			if err != nil {
				return 0, fmt.Errorf("select expired raw inventory evidence: %w", ErrUnavailable)
			}
			// Inventory acceptance serializes device then head before it samples
			// PostgreSQL time and inserts its observation. Taking that same order
			// makes the following eligibility check see either side of an accept,
			// never an in-between state.
			lockedDevice, err := queries.LockRetentionInventoryDevice(ctx, payload.DeviceID)
			if err != nil || !lockedDevice.Valid || lockedDevice.Bytes != payload.DeviceID.Bytes {
				return 0, fmt.Errorf("lock retention inventory device: %w", ErrUnavailable)
			}
			_, err = queries.LockRetentionInventoryHead(ctx, payload.DeviceID)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return 0, fmt.Errorf("lock retention inventory head: %w", ErrUnavailable)
			}
			removed, err := queries.DeleteRecheckedExpiredRawInventoryEvidencePayload(ctx, retentiondb.DeleteRecheckedExpiredRawInventoryEvidencePayloadParams{
				DeviceID: payload.DeviceID, EvidenceDigest: payload.EvidenceDigest, CutoffAt: cutoffAt,
			})
			if err != nil {
				return 0, fmt.Errorf("delete expired raw inventory evidence: %w", ErrUnavailable)
			}
			affectedCount += removed
		}
		return affectedCount, nil
	case NormalizedInventoryHistory:
		return deleteNormalizedHistory(ctx, tx, queries, cutoffAt, batchSize)
	case AuditEvents:
		affectedCount, err := queries.DeleteExpiredDeliveredAuditEvents(ctx, retentiondb.DeleteExpiredDeliveredAuditEventsParams{CutoffAt: cutoffAt, BatchSize: batchSize})
		if err != nil || affectedCount < 0 || affectedCount > int64(batchSize) {
			return 0, fmt.Errorf("delete expired audit events: %w", ErrUnavailable)
		}
		remaining := batchSize - int32(affectedCount) // #nosec G115 -- the returned count is checked against the int32 batch.
		notifications, err := deleteNotificationHistory(ctx, queries, cutoffAt, remaining)
		if err != nil {
			return 0, err
		}
		return affectedCount + notifications, nil
	case CommandOutput:
		operationCount, err := queries.DeleteExpiredOperationOutput(ctx, retentiondb.DeleteExpiredOperationOutputParams{CutoffAt: cutoffAt, BatchSize: batchSize})
		if err != nil {
			return 0, fmt.Errorf("delete expired operation output: %w", ErrUnavailable)
		}
		commandCount, err := queries.DeleteExpiredCommandOutput(ctx, retentiondb.DeleteExpiredCommandOutputParams{CutoffAt: cutoffAt, BatchSize: batchSize})
		if err != nil {
			return 0, fmt.Errorf("delete expired command output: %w", ErrUnavailable)
		}
		return operationCount + commandCount, nil
	case OperationDeliveryAttempts:
		affectedCount, err := queries.DeleteExpiredOperationDeliveryAttempts(ctx, retentiondb.DeleteExpiredOperationDeliveryAttemptsParams{CutoffAt: cutoffAt, BatchSize: batchSize})
		if err != nil {
			return 0, fmt.Errorf("delete expired operation delivery attempts: %w", ErrUnavailable)
		}
		return affectedCount, nil
	case Operations:
		affectedCount, err := queries.DeleteExpiredTerminalOperations(ctx, retentiondb.DeleteExpiredTerminalOperationsParams{CutoffAt: cutoffAt, BatchSize: batchSize})
		if err != nil {
			return 0, fmt.Errorf("delete expired terminal operations: %w", ErrUnavailable)
		}
		return affectedCount, nil
	case CommandAnalytics:
		affectedCount, err := commandanalytics.Sweep(ctx, tx, cutoff, batchSize)
		if err != nil {
			return 0, fmt.Errorf("delete expired command analytics: %w", ErrUnavailable)
		}
		return affectedCount, nil
	default:
		return 0, ErrUnsupportedClass
	}
}

func deleteEndpointLogBatches(ctx context.Context, tx pgx.Tx, retentionClass string, cutoff time.Time, batchSize int32) (int64, error) {
	var affected int64
	err := tx.QueryRow(ctx, `WITH candidates AS MATERIALIZED (
		SELECT 'batch'::text AS kind,id,received_at FROM endpoint_log_stream_batches
		WHERE retention_class = $1 AND received_at < $2
		UNION ALL
		SELECT 'refusal'::text AS kind,id,received_at FROM endpoint_log_stream_refused_receipts
		WHERE retention_class = $1 AND received_at < $2
		ORDER BY received_at, id, kind
		LIMIT $3
	), deleted_batches AS (
		DELETE FROM endpoint_log_stream_batches AS batch
		USING candidates
		WHERE candidates.kind = 'batch' AND batch.id = candidates.id
		RETURNING 1
	), deleted_refusals AS (
		DELETE FROM endpoint_log_stream_refused_receipts AS refusal
		USING candidates
		WHERE candidates.kind = 'refusal' AND refusal.id = candidates.id
		RETURNING 1
	) SELECT (SELECT count(*) FROM deleted_batches) + (SELECT count(*) FROM deleted_refusals)`, retentionClass, cutoff.UTC(), batchSize).Scan(&affected)
	if err != nil {
		return 0, fmt.Errorf("delete expired endpoint log batches: %w: %w", err, ErrUnavailable)
	}
	if affected < 0 {
		return 0, fmt.Errorf("delete expired endpoint log batches returned a negative count: %w", ErrUnavailable)
	}
	return affected, nil
}

func parseID(value string) (uuid.UUID, error) {
	return canonicalid.ParseOr(value, ErrInvalidInput)
}

func retentionBatchSize(value int) (int32, bool) {
	if value <= 0 || int64(value) > int64(^uint32(0)>>1) {
		return 0, false
	}
	return int32(value), true // #nosec G115 -- value is bounded by MaxInt32 above.
}

func fromPGTimestamp(value pgtype.Timestamptz) (time.Time, error) {
	if !value.Valid {
		return time.Time{}, ErrUnavailable
	}
	return value.Time.UTC(), nil
}

func resultFromReceipt(receipt retentiondb.RetentionMaintenanceReceipt) (Result, error) {
	if !receipt.RunID.Valid {
		return Result{}, ErrUnavailable
	}
	cutoffAt, err := fromPGTimestamp(receipt.CutoffAt)
	if err != nil {
		return Result{}, err
	}
	completedAt, err := fromPGTimestamp(receipt.CompletedAt)
	if err != nil {
		return Result{}, err
	}
	return Result{runID: uuid.UUID(receipt.RunID.Bytes).String(), class: Class(receipt.RetentionClass), cutoffAt: cutoffAt, affectedCount: receipt.AffectedCount, completedAt: completedAt}, nil
}

// A committed full page hints which relations can fill the next page. It
// carries no row IDs or authority. Each deletion still checks the live policy
// and references, and a restart simply resumes the ordinary fair sweep.
type transientBacklog struct{ busy []int }

func deleteTransientState(ctx context.Context, tx pgx.Tx, queries *retentiondb.Queries, cutoffAt, deviceSessionReceiptCutoffAt pgtype.Timestamptz, now time.Time, batchSize int32, previous, next *transientBacklog) (int64, error) {
	steps := []func(int32) (int64, error){
		func(size int32) (int64, error) {
			return deleteExpiredDeviceAuthorityAdmission(ctx, queries, cutoffAt, size)
		},
		func(size int32) (int64, error) {
			return queries.DeleteExpiredOIDCAuthorizationAttempts(ctx, retentiondb.DeleteExpiredOIDCAuthorizationAttemptsParams{CutoffAt: cutoffAt, BatchSize: size})
		},
		func(size int32) (int64, error) {
			ids, err := queries.LockExpiredUnreferencedBrowserSessions(ctx, retentiondb.LockExpiredUnreferencedBrowserSessionsParams{CutoffAt: cutoffAt, BatchSize: size})
			if err != nil || len(ids) == 0 {
				return 0, err
			}
			// An author may have committed after discovery took its snapshot but
			// before it locked the session. Only the fresh statement can see that link.
			return queries.DeleteRecheckedExpiredUnreferencedBrowserSessions(ctx, retentiondb.DeleteRecheckedExpiredUnreferencedBrowserSessionsParams{SessionIds: ids, CutoffAt: cutoffAt})
		},
		func(size int32) (int64, error) {
			return queries.DeleteExpiredUnreferencedDeviceAuthenticationChallenges(ctx, retentiondb.DeleteExpiredUnreferencedDeviceAuthenticationChallengesParams{CutoffAt: cutoffAt, BatchSize: size})
		},
		func(size int32) (int64, error) {
			return queries.TombstoneExpiredReferencedDeviceAuthenticationChallenges(ctx, retentiondb.TombstoneExpiredReferencedDeviceAuthenticationChallengesParams{CutoffAt: cutoffAt, BatchSize: size})
		},
		func(size int32) (int64, error) {
			return queries.DeleteExpiredUnreferencedEnrollmentClaims(ctx, retentiondb.DeleteExpiredUnreferencedEnrollmentClaimsParams{CutoffAt: cutoffAt, BatchSize: size})
		},
		func(size int32) (int64, error) {
			return queries.TombstoneExpiredReferencedEnrollmentClaims(ctx, retentiondb.TombstoneExpiredReferencedEnrollmentClaimsParams{CutoffAt: cutoffAt, BatchSize: size})
		},
		func(size int32) (int64, error) {
			return queries.DeleteExpiredTerminalRotationReplays(ctx, retentiondb.DeleteExpiredTerminalRotationReplaysParams{CutoffAt: cutoffAt, BatchSize: size})
		},
		func(size int32) (int64, error) {
			return queries.DeleteExpiredRotationChallenges(ctx, retentiondb.DeleteExpiredRotationChallengesParams{CutoffAt: cutoffAt, BatchSize: size})
		},
		func(size int32) (int64, error) {
			return queries.DeleteExpiredUnreferencedRotationOperations(ctx, retentiondb.DeleteExpiredUnreferencedRotationOperationsParams{CutoffAt: cutoffAt, BatchSize: size})
		},
		func(size int32) (int64, error) {
			return queries.TombstoneExpiredReferencedRotationOperations(ctx, retentiondb.TombstoneExpiredReferencedRotationOperationsParams{CutoffAt: cutoffAt, BatchSize: size})
		},
		func(size int32) (int64, error) {
			return queries.DeleteExpiredUnreferencedDeviceSessions(ctx, retentiondb.DeleteExpiredUnreferencedDeviceSessionsParams{CutoffAt: cutoffAt, BatchSize: size})
		},
		func(size int32) (int64, error) {
			return queries.TombstoneExpiredReferencedDeviceSessions(ctx, retentiondb.TombstoneExpiredReferencedDeviceSessionsParams{CutoffAt: cutoffAt, BatchSize: size})
		},
		func(size int32) (int64, error) {
			return queries.DeleteExpiredDeviceSessionsWithOnlyDeviceSessionReceipts(ctx, retentiondb.DeleteExpiredDeviceSessionsWithOnlyDeviceSessionReceiptsParams{CutoffAt: deviceSessionReceiptCutoffAt, BatchSize: size})
		},
		func(size int32) (int64, error) {
			command, err := tx.Exec(ctx, `DELETE FROM materialized_export_jobs WHERE id IN (
				SELECT id FROM materialized_export_jobs WHERE expires_at <= $1 ORDER BY expires_at, id LIMIT $2)`, now.UTC(), size)
			if err != nil {
				return 0, err
			}
			return command.RowsAffected(), nil
		},
		func(size int32) (int64, error) {
			return closePreauthorizedRecovery(ctx, tx, cutoffAt, now, size)
		},
		func(size int32) (int64, error) {
			// Audit exports, like materialized exports, use their own expiry.
			var cleared int64
			if err := tx.QueryRow(ctx, `SELECT public.clear_expired_audit_exports($1)`, int64(size)).Scan(&cleared); err != nil || cleared < 0 || cleared > int64(size) {
				return 0, ErrUnavailable
			}
			return cleared, nil
		},
		func(size int32) (int64, error) {
			// A successor in the same device and revision makes this row
			// redundant. Even the last report on a past revision can replay.
			tag, err := tx.Exec(ctx, `DELETE FROM tap_reader_reports AS report USING (
				SELECT older.device_id, older.effective_revision, older.observed_at FROM tap_reader_reports AS older
				WHERE EXISTS (SELECT 1 FROM tap_reader_reports AS newer WHERE newer.device_id=older.device_id
					AND newer.effective_revision=older.effective_revision AND newer.observed_at>older.observed_at)
				ORDER BY older.device_id, older.effective_revision, older.observed_at LIMIT $1
			) AS superseded WHERE (report.device_id, report.effective_revision, report.observed_at)=
				(superseded.device_id, superseded.effective_revision, superseded.observed_at)`, size)
			return tag.RowsAffected(), err
		},
	}
	start, err := nextMaintenanceStep(ctx, queries, TransientAuthDeviceState, len(steps))
	if err != nil {
		return 0, fmt.Errorf("select transient retention relation: %w", ErrUnavailable)
	}
	// Empty anti-joins can visit every live session. Between full sweeps,
	// first offer a page to a relation that filled its share. A short page
	// spends the remainder on a full sweep. Revisit every relation on wrap
	// and at least every sixteen passes, even as the step list grows.
	const backlogSweepInterval = 16
	var used int64
	if start%backlogSweepInterval != 0 && int(batchSize) > len(steps) && previous != nil && len(previous.busy) > 0 {
		index := previous.busy[(start-1)%len(previous.busy)]
		used, err = steps[index](batchSize)
		if err != nil {
			return 0, fmt.Errorf("delete transient backlog: %w", ErrUnavailable)
		}
		if used >= int64(batchSize) {
			next.busy = previous.busy
			return used, nil
		}
	}
	n, err := runFairSteps(steps, start, batchSize-int32(used), next)
	return n + used, err
}

// runFairSteps spends one batch across relations. Each relation first gets an
// even share, in rotating order. A relation that used its whole share may hold
// more, so the unused part of the batch is offered again to those relations
// only. The maintenance task stops paging a class when the total is below
// batchSize. Rows skipped due to concurrent locks can wait for the next run.
func runFairSteps(steps []func(int32) (int64, error), start int, batchSize int32, next *transientBacklog) (int64, error) {
	const what = "delete expired transient authority state"
	var affectedCount int64
	pending := make([]int, 0, len(steps))
	for offset := range steps {
		pending = append(pending, (start+offset)%len(steps))
	}
	for len(pending) > 0 {
		var saturated []int
		for position, index := range pending {
			remaining := batchSize - int32(affectedCount)
			if remaining <= 0 {
				return affectedCount, nil
			}
			slots, ok := retentionBatchSize(len(pending) - position)
			if !ok {
				return 0, fmt.Errorf("%s: %w", what, ErrUnavailable)
			}
			allocation := remaining / slots
			if allocation == 0 {
				allocation = 1
			}
			removed, err := steps[index](allocation)
			if err != nil {
				return 0, fmt.Errorf("%s: %w", what, ErrUnavailable)
			}
			affectedCount += removed
			if removed >= int64(allocation) {
				saturated = append(saturated, index)
			}
		}
		pending = saturated
		if affectedCount >= int64(batchSize) {
			next.busy = saturated
		}
	}
	return affectedCount, nil
}

// The statement trigger takes the reconciliation lock even for a DELETE
// that finds no rows. Probe first. If erasure wins between the probe and
// the delete, roll back the empty savepoint to release its lock as well.
func deleteChangeBatch(ctx context.Context, tx pgx.Tx, cutoff pgtype.Timestamptz, size int32) (int64, error) {
	var pending bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (
 SELECT FROM device_homebrew_inventory_package_changes c
 JOIN homebrew_inventory_observations o ON (o.device_id,o.observation_id)=(c.device_id,c.after_observation_id)
 WHERE o.accepted_at < $1)`, cutoff).Scan(&pending); err != nil || !pending {
		return 0, err
	}
	page, err := tx.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = page.Rollback(ctx) }()
	// Bound the number of version minima recomputed under one lock,
	// including when a larger policy batch is configured.
	removed, err := retentiondb.New(page).DeleteExpiredInventoryPackageChanges(ctx, retentiondb.DeleteExpiredInventoryPackageChangesParams{
		CutoffAt: cutoff, BatchSize: min(size, 256),
	})
	if err != nil {
		return 0, err
	}
	if removed == 0 {
		return 0, page.Rollback(ctx)
	}
	return removed, page.Commit(ctx)
}

func deleteNormalizedHistory(ctx context.Context, tx pgx.Tx, queries *retentiondb.Queries, cutoffAt pgtype.Timestamptz, batchSize int32) (int64, error) {
	steps := []func(int32) (int64, error){
		func(size int32) (int64, error) {
			return deleteChangeBatch(ctx, tx, cutoffAt, size)
		},
		func(size int32) (int64, error) {
			// Commit an artifact batch on its own, then revisit observations
			// with the remaining selections as their retention boundary.
			n, err := queries.DeleteExpiredSBOMArtifacts(ctx, size)
			if err != nil || n != 0 {
				return n, err
			}
			return queries.DeleteUnreferencedExpiredInventoryObservations(ctx, retentiondb.DeleteUnreferencedExpiredInventoryObservationsParams{CutoffAt: cutoffAt, BatchSize: size})
		},
	}
	// Older schemas have no daily history to prune. Keep their original cursor
	// ordering when replaying retention against a predecessor schema.
	var hasTrends bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.daily_fleet_trends') IS NOT NULL`).Scan(&hasTrends); err != nil {
		return 0, err
	}
	if hasTrends {
		steps = append(steps, func(size int32) (int64, error) {
			// Retain the cutoff UTC day as a whole.
			tag, err := tx.Exec(ctx, `DELETE FROM daily_fleet_trends WHERE (day, metric, dimension) IN (
    SELECT day, metric, dimension FROM daily_fleet_trends
    WHERE day < ($1::timestamptz AT TIME ZONE 'UTC')::date
    ORDER BY day, metric, dimension LIMIT $2
)`, cutoffAt, size)
			return tag.RowsAffected(), err
		})
	}
	start, err := nextMaintenanceStep(ctx, queries, NormalizedInventoryHistory, len(steps))
	if err != nil {
		return 0, fmt.Errorf("select normalized retention relation: %w", ErrUnavailable)
	}
	// The persistent cursor still rotates the first choice. Stop after
	// one nonempty relation so the next one starts with the lock released.
	for offset := range steps {
		n, err := steps[(start+offset)%len(steps)](batchSize)
		if err != nil {
			return 0, fmt.Errorf("delete expired inventory history: %w", ErrUnavailable)
		}
		if n != 0 {
			return n, nil
		}
	}
	return 0, nil
}

func nextMaintenanceStep(ctx context.Context, queries *retentiondb.Queries, class Class, stepCount int) (int, error) {
	stepCount32, ok := retentionBatchSize(stepCount)
	if !ok {
		return 0, ErrUnavailable
	}
	nextStep, err := queries.GetRetentionMaintenanceCursor(ctx, string(class))
	if errors.Is(err, pgx.ErrNoRows) {
		nextStep = 0
	} else if err != nil {
		return 0, err
	}
	cursor := nextStep % stepCount32
	start := int(cursor)
	if err := queries.SetRetentionMaintenanceCursor(ctx, retentiondb.SetRetentionMaintenanceCursorParams{
		RetentionClass: string(class),
		NextStep:       (cursor + 1) % stepCount32,
	}); err != nil {
		return 0, err
	}
	return start, nil
}

func deleteExpiredDeviceAuthorityAdmission(ctx context.Context, queries *retentiondb.Queries, cutoffAt pgtype.Timestamptz, batchSize int32) (int64, error) {
	var affectedCount int64
	for affectedCount < int64(batchSize) {
		candidate, err := queries.SelectNextExpiredDeviceAuthorityAdmission(ctx, cutoffAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return affectedCount, nil
		}
		if err != nil {
			return 0, err
		}
		if err := queries.LockRetentionDeviceAdmissionKey(ctx, candidate); err != nil {
			return 0, err
		}
		removed, err := queries.DeleteRecheckedExpiredDeviceAuthorityAdmission(ctx, retentiondb.DeleteRecheckedExpiredDeviceAuthorityAdmissionParams{
			KeyDigest: candidate,
			CutoffAt:  cutoffAt,
		})
		if err != nil {
			return 0, err
		}
		affectedCount += removed
	}
	return affectedCount, nil
}
