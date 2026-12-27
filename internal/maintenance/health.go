package maintenance

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/retentionpolicy"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/maintenancedb"
)

var ErrHealthForbidden = errors.New("maintenance health authority is unavailable")

const maintenanceHealthGlobalDomain = "global"

var expectedMaintenanceHealthDomains = [...]Domain{
	DomainExternalDeviceMetadata,
	DomainQuota,
	DomainRetention,
	DomainTransient,
}

type HealthDomain struct {
	Domain          string     `json:"domain"`
	ReceiptState    string     `json:"receiptState"`
	LastCompletedAt *time.Time `json:"lastCompletedAt"`
	CursorState     string     `json:"cursorState"`
	LeaseState      string     `json:"leaseState"`
	DueState        string     `json:"dueState"`
	LastErrorClass  string     `json:"lastErrorClass"`
	LastErrorAt     *time.Time `json:"lastErrorAt"`
	BacklogState    string     `json:"backlogState"`
}

type HealthView struct {
	Domains []HealthDomain `json:"domains"`
}

type HealthService struct {
	pool           *pgxpool.Pool
	logger         *slog.Logger
	adeSyncEnabled bool
}

// externalMetadataConfiguredQuery asks whether a source was set up. Its job is
// composed only when one is.
const externalMetadataConfiguredQuery = `SELECT EXISTS(SELECT 1 FROM external_device_metadata_provider_configurations WHERE connection_id IS NOT NULL)`

// quotaPassUnfinishedQuery asks whether the quota scan has further to go. A
// pass is bounded by the counters it examines, so its receipt, which counts
// removals, cannot say: the stored cursor is empty only after the last page.
// #nosec G101 -- this is a public SQL query, not a credential.
const quotaPassUnfinishedQuery = `SELECT EXISTS(SELECT 1 FROM quota_maintenance_cursors AS scan
JOIN quota_maintenance_receipts AS receipt USING (maintenance_class)
WHERE receipt.run_id = $1 AND scan.bucket_name IS NOT NULL)`

func NewHealthService(pool *pgxpool.Pool) *HealthService {
	return NewHealthServiceWithLogger(pool, obs.Logger(context.Background()))
}

func NewHealthServiceWithLogger(pool *pgxpool.Pool, logger *slog.Logger) *HealthService {
	return &HealthService{pool: pool, logger: logger}
}

type healthLoggerContextKey struct{}

func (service *HealthService) Read(ctx context.Context, userID, sessionID string) (HealthView, error) {
	if service == nil || service.pool == nil {
		return HealthView{}, ErrHealthForbidden
	}
	actor := auth.ReadActor(ctx, userID, sessionID)
	if service.logger != nil {
		ctx = context.WithValue(ctx, healthLoggerContextKey{}, service.logger)
	}
	var view HealthView
	txCtx := obs.WithTransactionOperation(ctx, obs.TransactionMaintenanceHealthRead)
	err := store.WithTx(txCtx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return healthUnavailable(ctx, maintenanceHealthGlobalDomain, "database-now", obs.FailureAttribute(err))
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, actor, now, authz.GovernanceRead); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrHealthForbidden
			}
			return healthUnavailable(ctx, maintenanceHealthGlobalDomain, "session-capability-read", obs.FailureAttribute(err))
		}
		queries := maintenancedb.New(tx)
		rows, err := queries.MaintenanceHealthRows(ctx)
		if err != nil {
			return healthUnavailable(ctx, maintenanceHealthGlobalDomain, "health-rows-query", obs.FailureAttribute(err))
		}
		if !healthRowsCoverDomains(rows) {
			return healthUnavailable(ctx, maintenanceHealthGlobalDomain, "health-rows-domains", "actual", healthRowDomains(rows), "expected", expectedMaintenanceHealthDomains)
		}
		view.Domains = make([]HealthDomain, 0, len(rows))
		for _, row := range rows {
			if Domain(row.Domain) == DomainExternalDeviceMetadata {
				var configured bool
				if err := tx.QueryRow(ctx, externalMetadataConfiguredQuery).Scan(&configured); err != nil {
					return healthUnavailable(ctx, row.Domain, "external-metadata-configuration-query", obs.FailureAttribute(err))
				}
				if !configured {
					view.Domains = append(view.Domains, HealthDomain{Domain: row.Domain, ReceiptState: "absent", CursorState: "uninitialized", LeaseState: "none", DueState: "not-configured", LastErrorClass: "none", BacklogState: "unknown"})
					continue
				}
			}
			var configured *configuredParent
			if Domain(row.Domain) == DomainRetention && row.CompletedRunID.Valid {
				var exists bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM retention_policy_run_snapshots WHERE run_id=$1)`, row.CompletedRunID).Scan(&exists); err != nil {
					return healthUnavailable(ctx, row.Domain, "configured-parent-snapshot-query", "run_id", row.CompletedRunID, obs.FailureAttribute(err))
				}
				if exists {
					policy, err := retentionpolicy.RunPolicyInTransaction(ctx, tx, uuid.UUID(row.CompletedRunID.Bytes))
					if err != nil {
						return healthUnavailable(ctx, row.Domain, "configured-parent-snapshot", "run_id", row.CompletedRunID, obs.FailureAttribute(err))
					}
					// A parent bound before the ADE refusal class was installed
					// was executed without it; every later parent must receipt it.
					var requiresADE, requiresAnalytics bool
					if err := tx.QueryRow(ctx, `SELECT s.bound_at >= i.introduced_at,
COALESCE((s.policy->>'commandAnalyticsScheduled')::boolean, false) FROM retention_policy_run_snapshots s
JOIN retention_execution_class_introductions i ON i.retention_class = $2
WHERE s.run_id = $1`, row.CompletedRunID, string(retention.ADEMinimumRefusals)).Scan(&requiresADE, &requiresAnalytics); err != nil {
						return healthUnavailable(ctx, row.Domain, "configured-parent-class-introduction", "run_id", row.CompletedRunID, obs.FailureAttribute(err))
					}
					configured = &configuredParent{policy: policy, requiresADE: requiresADE, requiresAnalytics: requiresAnalytics}
				}
			}
			domain, err := projectHealthDomain(ctx, queries, row, configured)
			if err != nil {
				return err
			}
			// A pass that removed nothing is no sign of work waiting, however
			// many live counters are still to be examined.
			if Domain(row.Domain) == DomainQuota && domain.BacklogState == "possible" {
				var unfinished bool
				if err := tx.QueryRow(ctx, quotaPassUnfinishedQuery, row.CompletedRunID).Scan(&unfinished); err != nil {
					return healthUnavailable(ctx, row.Domain, "quota-cursor-query", "run_id", row.CompletedRunID, obs.FailureAttribute(err))
				}
				if !unfinished {
					domain.BacklogState = "not-indicated"
				}
			}
			// Retention receipts count no status reports, so ask whether the
			// run left expired ones behind.
			if Domain(row.Domain) == DomainRetention && domain.BacklogState == "not-indicated" {
				raw := uuid.NewSHA1(uuid.UUID(row.CompletedRunID.Bytes), []byte(retention.RawInventoryEvidence))
				left, err := statusReportsLeft(ctx, tx, raw)
				if err != nil {
					return healthUnavailable(ctx, row.Domain, "status-report-backlog-query", "run_id", row.CompletedRunID, obs.FailureAttribute(err))
				}
				if left {
					domain.BacklogState = "possible"
				}
			}
			view.Domains = append(view.Domains, domain)
		}
		if service.adeSyncEnabled {
			adeDomain, configured, err := adeSyncHealth(ctx, tx, now)
			if err != nil {
				return err
			}
			if configured {
				view.Domains = append(view.Domains, adeDomain)
			}
		}
		return nil
	})
	if errors.Is(err, ErrHealthForbidden) {
		return HealthView{}, ErrHealthForbidden
	}
	if err != nil {
		return HealthView{}, healthUnavailable(ctx, maintenanceHealthGlobalDomain, "read-transaction", obs.FailureAttribute(err))
	}
	return view, nil
}

// statusReportsLeft reports whether a raw evidence run left expired status
// reports behind, by the sweep's own rule. It walks the unpruned reports older
// than the cutoff, newest first because a run that stopped early left those, and
// stops at the first expired one. The cutoff is read first: joined to the
// receipt, the rule is worked out for every old report before one is picked.
func statusReportsLeft(ctx context.Context, tx pgx.Tx, runID uuid.UUID) (bool, error) {
	var cutoff time.Time
	if err := tx.QueryRow(ctx, `SELECT cutoff_at FROM retention_maintenance_receipts WHERE run_id=$1`, runID).Scan(&cutoff); errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	// Not EXISTS, which drops the order.
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM expired_mdm_declaration_status_reports($1)
ORDER BY received_at DESC,id DESC LIMIT 1`, cutoff).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func healthUnavailable(ctx context.Context, domain, check string, values ...any) error {
	attributes := make([]any, 0, 4+len(values))
	attributes = append(attributes, "maintenance.domain", domain, "maintenance.check", check)
	attributes = append(attributes, values...)
	healthLogger(ctx).ErrorContext(ctx, "maintenance health validation failed", attributes...)
	return ErrUnavailable
}

func healthLogger(ctx context.Context) *slog.Logger {
	if logger, _ := ctx.Value(healthLoggerContextKey{}).(*slog.Logger); logger != nil {
		return logger
	}
	return obs.Logger(ctx)
}

func healthRowDomains(rows []maintenancedb.MaintenanceHealthRowsRow) []string {
	domains := make([]string, len(rows))
	for index, row := range rows {
		domains[index] = row.Domain
	}
	return domains
}

func healthRowsCoverDomains(rows []maintenancedb.MaintenanceHealthRowsRow) bool {
	if len(rows) != len(expectedMaintenanceHealthDomains) {
		return false
	}
	for index, domain := range expectedMaintenanceHealthDomains {
		if rows[index].Domain != string(domain) {
			return false
		}
	}
	return true
}

func projectHealthDomain(ctx context.Context, queries *maintenancedb.Queries, row maintenancedb.MaintenanceHealthRowsRow, configured *configuredParent) (HealthDomain, error) {
	result := HealthDomain{Domain: row.Domain, ReceiptState: "absent", CursorState: "uninitialized", LeaseState: "none", DueState: "unknown", LastErrorClass: "none", BacklogState: "unknown"}
	if !validDomain(Domain(row.Domain)) || !row.DatabaseNow.Valid {
		return HealthDomain{}, healthUnavailable(ctx, row.Domain, "domain-or-database-time", "valid_domain", validDomain(Domain(row.Domain)), "database_now_valid", row.DatabaseNow.Valid)
	}
	if row.NextDueAt.Valid {
		if !row.OverdueAt.Valid || !row.OverdueAt.Time.After(row.NextDueAt.Time) {
			return HealthDomain{}, healthUnavailable(ctx, row.Domain, "cursor-overdue-after-next-due", "next_due_at", row.NextDueAt.Time, "overdue_at", row.OverdueAt)
		}
		result.CursorState = "scheduled"
		if row.RunID.Valid {
			result.CursorState = "run-attached"
		}
		if row.LeaseExpiresAt.Valid {
			if !row.RunID.Valid {
				return HealthDomain{}, healthUnavailable(ctx, row.Domain, "lease-requires-run", "lease_expires_at", row.LeaseExpiresAt.Time, "run_id_valid", row.RunID.Valid)
			}
			if row.DatabaseNow.Time.Before(row.LeaseExpiresAt.Time) {
				result.LeaseState = "active"
			} else {
				result.LeaseState = "expired"
			}
		}
		switch {
		case row.DatabaseNow.Time.Before(row.NextDueAt.Time):
			result.DueState = "scheduled"
		case row.DatabaseNow.Time.Before(row.OverdueAt.Time):
			result.DueState = "due"
		default:
			result.DueState = "overdue"
		}
	} else if row.OverdueAt.Valid || row.RunID.Valid || row.LeaseExpiresAt.Valid {
		return HealthDomain{}, healthUnavailable(ctx, row.Domain, "uninitialized-cursor-fields", "overdue_at_valid", row.OverdueAt.Valid, "run_id_valid", row.RunID.Valid, "lease_expires_at_valid", row.LeaseExpiresAt.Valid)
	}
	if row.LatestScheduledAt.Valid {
		if row.LatestCompletedAt.Valid && row.LatestCompletedAt.Time.Before(row.LatestScheduledAt.Time) {
			return HealthDomain{}, healthUnavailable(ctx, row.Domain, "latest-completion-before-schedule", "latest_scheduled_at", row.LatestScheduledAt.Time, "latest_completed_at", row.LatestCompletedAt.Time)
		}
	} else if row.LatestCompletedAt.Valid {
		return HealthDomain{}, healthUnavailable(ctx, row.Domain, "completion-without-schedule", "latest_completed_at", row.LatestCompletedAt.Time)
	}
	if row.LastFailureClass.Valid {
		if !row.FailureScheduledAt.Valid || !row.LastFailedAt.Valid || !validFailureClass(row.LastFailureClass.String) ||
			row.LastFailedAt.Time.Before(row.FailureScheduledAt.Time) ||
			(row.FailureCompletedAt.Valid && (row.FailureCompletedAt.Time.Before(row.FailureScheduledAt.Time) || row.LastFailedAt.Time.After(row.FailureCompletedAt.Time))) {
			return HealthDomain{}, healthUnavailable(ctx, row.Domain, "failure-run-ordering", "failure_class", row.LastFailureClass.String, "failure_scheduled_at", row.FailureScheduledAt, "failure_completed_at", row.FailureCompletedAt, "last_failed_at", row.LastFailedAt)
		}
		result.LastErrorClass = row.LastFailureClass.String
		failed := row.LastFailedAt.Time.UTC()
		result.LastErrorAt = &failed
	} else if row.FailureScheduledAt.Valid || row.FailureCompletedAt.Valid || row.LastFailedAt.Valid {
		return HealthDomain{}, healthUnavailable(ctx, row.Domain, "failure-fields-without-class", "failure_scheduled_at_valid", row.FailureScheduledAt.Valid, "failure_completed_at_valid", row.FailureCompletedAt.Valid, "last_failed_at_valid", row.LastFailedAt.Valid)
	}
	if !row.CompletedRunID.Valid {
		if row.ReceiptScheduledAt.Valid || row.ReceiptCompletedAt.Valid || completedPolicyFieldsPresent(row) {
			return HealthDomain{}, healthUnavailable(ctx, row.Domain, "receipt-without-completed-run", "receipt_scheduled_at_valid", row.ReceiptScheduledAt.Valid, "receipt_completed_at_valid", row.ReceiptCompletedAt.Valid, "policy_fields_present", completedPolicyFieldsPresent(row))
		}
		return result, nil
	}
	if !row.ReceiptScheduledAt.Valid || !row.ReceiptCompletedAt.Valid || row.ReceiptCompletedAt.Time.Before(row.ReceiptScheduledAt.Time) {
		return HealthDomain{}, healthUnavailable(ctx, row.Domain, "completed-run-receipt-ordering", "receipt_scheduled_at", row.ReceiptScheduledAt, "receipt_completed_at", row.ReceiptCompletedAt)
	}
	completed := row.ReceiptCompletedAt.Time.UTC()
	result.LastCompletedAt = &completed
	affected, err := receiptIndicatesBacklog(ctx, queries, row, configured)
	if err != nil {
		return HealthDomain{}, err
	}
	result.ReceiptState = "recorded"
	result.BacklogState = "not-indicated"
	if affected {
		result.BacklogState = "possible"
	}
	return result, nil
}

func receiptIndicatesBacklog(ctx context.Context, queries *maintenancedb.Queries, row maintenancedb.MaintenanceHealthRowsRow, configured *configuredParent) (bool, error) {
	if Domain(row.Domain) != DomainRetention && completedPolicyFieldsPresent(row) {
		return false, healthUnavailable(ctx, row.Domain, "unexpected-runtime-policy-fields", "policy_fields_present", true)
	}
	switch Domain(row.Domain) {
	case DomainExternalDeviceMetadata:
		receipt, err := queries.ExternalDeviceMetadataMaintenanceReceipt(ctx, row.CompletedRunID)
		if err != nil {
			return false, healthUnavailable(ctx, row.Domain, "external-metadata-receipt-query", "run_id", row.CompletedRunID, obs.FailureAttribute(err))
		}
		if receipt.Outcome != "succeeded" {
			return false, healthUnavailable(ctx, row.Domain, "external-metadata-receipt-outcome", "actual", receipt.Outcome, "expected", "succeeded")
		}
		if !validReceiptTime(receipt.FinishedAt, row.ReceiptScheduledAt, row.ReceiptCompletedAt) {
			return false, healthUnavailable(ctx, row.Domain, "external-metadata-receipt-time", "receipt_finished_at", receipt.FinishedAt, "run_scheduled_at", row.ReceiptScheduledAt, "run_completed_at", row.ReceiptCompletedAt)
		}
		if !receipt.StartedAt.Valid || receipt.StartedAt.Time.After(receipt.FinishedAt.Time) {
			return false, healthUnavailable(ctx, row.Domain, "external-metadata-receipt-start-time", "receipt_started_at", receipt.StartedAt, "receipt_finished_at", receipt.FinishedAt)
		}
		return false, nil
	case DomainQuota:
		receipt, err := queries.QuotaMaintenanceReceipt(ctx, row.CompletedRunID)
		if err != nil {
			return false, healthUnavailable(ctx, row.Domain, "quota-receipt-query", "run_id", row.CompletedRunID, obs.FailureAttribute(err))
		}
		if !validReceiptTime(receipt.CompletedAt, row.ReceiptScheduledAt, row.ReceiptCompletedAt) {
			return false, healthUnavailable(ctx, row.Domain, "quota-receipt-time", "receipt_completed_at", receipt.CompletedAt, "run_scheduled_at", row.ReceiptScheduledAt, "run_completed_at", row.ReceiptCompletedAt)
		}
		return receipt.AffectedCount > 0, nil
	case DomainTransient:
		receipts, err := queries.RetentionMaintenanceReceipts(ctx, []pgtype.UUID{row.CompletedRunID})
		// A run carries the batch it ran with; one from a release before the
		// batch was a setting has none and ran on the protocol default.
		transientBatch := ProtocolRuntimeSettings().TransientBatchSize
		if row.TransientBatchSize.Valid {
			if row.TransientBatchSize.Int64 <= 0 {
				return false, healthUnavailable(ctx, row.Domain, "transient-run-batch", "batch_size", row.TransientBatchSize.Int64)
			}
			transientBatch = uint64(row.TransientBatchSize.Int64) // #nosec G115 -- positivity checked immediately above.
		}
		policy := transientRetentionPolicy(transientBatch)
		if err != nil {
			return false, healthUnavailable(ctx, row.Domain, "transient-receipt-query", "run_id", row.CompletedRunID, obs.FailureAttribute(err))
		}
		if len(receipts) != 1 {
			return false, healthUnavailable(ctx, row.Domain, "transient-receipt-count", "actual", len(receipts), "expected", 1)
		}
		receipt := receipts[0]
		if !samePGUUID(receipt.RunID, row.CompletedRunID) {
			return false, healthUnavailable(ctx, row.Domain, "transient-receipt-run-id", "actual", receipt.RunID, "expected", row.CompletedRunID)
		}
		if receipt.RetentionClass != string(retention.TransientAuthDeviceState) {
			return false, healthUnavailable(ctx, row.Domain, "transient-receipt-class", "actual", receipt.RetentionClass, "expected", retention.TransientAuthDeviceState)
		}
		if !validReceiptTime(receipt.CompletedAt, row.ReceiptScheduledAt, row.ReceiptCompletedAt) {
			return false, healthUnavailable(ctx, row.Domain, "transient-receipt-time", "receipt_completed_at", receipt.CompletedAt, "run_scheduled_at", row.ReceiptScheduledAt, "run_completed_at", row.ReceiptCompletedAt)
		}
		if !retention.ValidStaticPolicyAuthority(retention.TransientAuthDeviceState, policy, receipt.PolicyAuthorityRevision, receipt.PolicyAuthorityFingerprint) {
			var window time.Duration
			var batchSize int
			windowOK, batchOK := false, false
			if policy != nil {
				window, windowOK = policy.Window(retention.TransientAuthDeviceState)
				batchSize, batchOK = policy.BatchSize(retention.TransientAuthDeviceState)
			}
			return false, healthUnavailable(ctx, row.Domain, "transient-receipt-static-authority", "actual_revision", receipt.PolicyAuthorityRevision, "actual_fingerprint", fmt.Sprintf("%x", receipt.PolicyAuthorityFingerprint), "expected_revision", 0, "expected_window", window, "expected_window_valid", windowOK, "expected_batch_size", batchSize, "expected_batch_size_valid", batchOK)
		}
		return receipt.AffectedCount >= int64(transientBatch), nil // #nosec G115 -- a protocol bound.
	case DomainRetention:
		if configured != nil {
			return configuredReceiptBacklog(ctx, queries, row, *configured)
		}
		if !row.RetentionPolicyRevision.Valid || !row.RetentionRawEvidenceDays.Valid || !row.RetentionHistoryDays.Valid || !row.RetentionCadenceSeconds.Valid || !row.RetentionBatchSize.Valid {
			return false, healthUnavailable(ctx, row.Domain, "retention-runtime-policy-fields", "revision_valid", row.RetentionPolicyRevision.Valid, "raw_evidence_days_valid", row.RetentionRawEvidenceDays.Valid, "history_days_valid", row.RetentionHistoryDays.Valid, "cadence_seconds_valid", row.RetentionCadenceSeconds.Valid, "batch_size_valid", row.RetentionBatchSize.Valid)
		}
		if row.RetentionPolicyRevision.Int64 <= 0 || row.RetentionRawEvidenceDays.Int64 <= 0 || row.RetentionHistoryDays.Int64 < 0 ||
			row.RetentionCadenceSeconds.Int64 <= 0 || row.RetentionBatchSize.Int64 <= 0 {
			return false, healthUnavailable(ctx, row.Domain, "retention-runtime-policy-values", "revision", row.RetentionPolicyRevision.Int64, "raw_evidence_days", row.RetentionRawEvidenceDays.Int64, "history_days", row.RetentionHistoryDays.Int64, "cadence_seconds", row.RetentionCadenceSeconds.Int64, "batch_size", row.RetentionBatchSize.Int64)
		}
		policy := retention.RuntimePolicy{
			Revision:                  uint64(row.RetentionPolicyRevision.Int64),  // #nosec G115 -- positivity checked immediately above.
			RawEvidenceRetentionDays:  uint64(row.RetentionRawEvidenceDays.Int64), // #nosec G115 -- positivity checked immediately above.
			HistoryRetentionDays:      uint64(row.RetentionHistoryDays.Int64),     // #nosec G115 -- non-negativity checked immediately above.
			MaintenanceCadenceSeconds: uint64(row.RetentionCadenceSeconds.Int64),  // #nosec G115 -- positivity checked immediately above.
			MaintenanceBatchSize:      uint64(row.RetentionBatchSize.Int64),       // #nosec G115 -- positivity checked immediately above.
		}
		if !retention.ValidRuntimePolicyAuthority(policy, row.RetentionPolicyRevision.Int64, row.RetentionPolicyFingerprint) {
			return false, healthUnavailable(ctx, row.Domain, "retention-runtime-policy-authority", "revision", row.RetentionPolicyRevision.Int64, "fingerprint", fmt.Sprintf("%x", row.RetentionPolicyFingerprint))
		}
		classes, err := RetentionClasses(RetentionConfiguration{RawEvidenceDays: policy.RawEvidenceRetentionDays, CompactedHistoryDays: policy.HistoryRetentionDays})
		if err != nil {
			return false, healthUnavailable(ctx, row.Domain, "retention-classes", "raw_evidence_days", policy.RawEvidenceRetentionDays, "history_days", policy.HistoryRetentionDays, obs.FailureAttribute(err))
		}
		parent := uuid.UUID(row.CompletedRunID.Bytes)
		ids := make([]pgtype.UUID, len(classes))
		for index, class := range classes {
			ids[index] = pgconv.UUID(uuid.NewSHA1(parent, []byte(class)))
		}
		receipts, err := queries.RetentionMaintenanceReceipts(ctx, ids)
		if err != nil {
			return false, healthUnavailable(ctx, row.Domain, "retention-receipts-query", "run_ids", ids, obs.FailureAttribute(err))
		}
		if len(receipts) != len(classes) {
			return false, healthUnavailable(ctx, row.Domain, "retention-receipt-count", "actual", len(receipts), "expected", len(classes))
		}
		expected := make(map[string]struct{}, len(classes))
		for _, class := range classes {
			expected[string(class)] = struct{}{}
		}
		for _, receipt := range receipts {
			class := retention.Class(receipt.RetentionClass)
			child := uuid.NewSHA1(parent, []byte(class))
			if _, ok := expected[receipt.RetentionClass]; !ok {
				return false, healthUnavailable(ctx, row.Domain, "retention-receipt-class", "actual", receipt.RetentionClass, "expected_classes", expected)
			}
			if !samePGUUID(receipt.RunID, pgconv.UUID(child)) {
				return false, healthUnavailable(ctx, row.Domain, "retention-receipt-run-id", "class", receipt.RetentionClass, "actual", receipt.RunID, "expected", pgconv.UUID(child))
			}
			if receipt.PolicyAuthorityRevision != row.RetentionPolicyRevision.Int64 {
				return false, healthUnavailable(ctx, row.Domain, "retention-receipt-authority-revision", "class", receipt.RetentionClass, "actual", receipt.PolicyAuthorityRevision, "expected", row.RetentionPolicyRevision.Int64)
			}
			if !bytes.Equal(receipt.PolicyAuthorityFingerprint, row.RetentionPolicyFingerprint) {
				obs.LoggerWithRequestID(ctx, healthLogger(ctx)).WarnContext(ctx, "maintenance health receipt authority is distinct from the parent snapshot", "maintenance.domain", row.Domain, "maintenance.check", "retention-receipt-authority-fingerprint", "class", receipt.RetentionClass, "actual", fmt.Sprintf("%x", receipt.PolicyAuthorityFingerprint), "parent_fingerprint", fmt.Sprintf("%x", row.RetentionPolicyFingerprint), "receipt_revision", receipt.PolicyAuthorityRevision, "parent_revision", row.RetentionPolicyRevision.Int64)
			}
			if !validReceiptTime(receipt.CompletedAt, row.ReceiptScheduledAt, row.ReceiptCompletedAt) {
				return false, healthUnavailable(ctx, row.Domain, "retention-receipt-time", "class", receipt.RetentionClass, "receipt_completed_at", receipt.CompletedAt, "run_scheduled_at", row.ReceiptScheduledAt, "run_completed_at", row.ReceiptCompletedAt)
			}
			delete(expected, receipt.RetentionClass)
		}
		if len(expected) != 0 {
			return false, healthUnavailable(ctx, row.Domain, "retention-receipts-missing-classes", "missing_classes", expected)
		}
		return undrainedClass(ctx, queries, row, parent, classes, func(retention.Class) int64 { return row.RetentionBatchSize.Int64 })
	default:
		return false, healthUnavailable(ctx, row.Domain, "unsupported-domain", "domain", row.Domain)
	}
}

// undrainedClass reports whether the final pass still called for another
// page when the retention run reached its pass limit.
func undrainedClass(ctx context.Context, queries *maintenancedb.Queries, row maintenancedb.MaintenanceHealthRowsRow, parent uuid.UUID, classes []retention.Class, batch func(retention.Class) int64) (bool, error) {
	ids := make([]pgtype.UUID, len(classes))
	for index, class := range classes {
		ids[index] = pgconv.UUID(drainPassRunID(parent, class, retentionDrainPasses))
	}
	receipts, err := queries.RetentionMaintenanceReceipts(ctx, ids)
	if err != nil {
		return false, healthUnavailable(ctx, row.Domain, "retention-last-pass-receipts-query", "run_ids", ids, obs.FailureAttribute(err))
	}
	for _, receipt := range receipts {
		class := retention.Class(receipt.RetentionClass)
		if retentionNeedsAnotherPass(class, receipt.AffectedCount, batch(class)) {
			return true, nil
		}
	}
	return false, nil
}

func validFailureClass(value string) bool {
	switch failureClass(value) {
	case failureTask, failureInterrupted, failureLeaseRenewal, failureSchedule, failureStorage:
		return true
	default:
		return false
	}
}

func completedPolicyFieldsPresent(row maintenancedb.MaintenanceHealthRowsRow) bool {
	return row.RetentionPolicyRevision.Valid || row.RetentionRawEvidenceDays.Valid || row.RetentionHistoryDays.Valid ||
		row.RetentionCadenceSeconds.Valid || row.RetentionBatchSize.Valid || len(row.RetentionPolicyFingerprint) != 0
}

func validReceiptTime(receipt, scheduled, completed pgtype.Timestamptz) bool {
	return receipt.Valid && scheduled.Valid && completed.Valid && !receipt.Time.Before(scheduled.Time) && !receipt.Time.After(completed.Time)
}

func samePGUUID(left, right pgtype.UUID) bool {
	return left.Valid && right.Valid && left.Bytes == right.Bytes
}
