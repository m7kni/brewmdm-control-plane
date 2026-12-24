package audit

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	retention "github.com/m7kni/brewmdm-control-plane/internal/retentioncontract"
)

type retentionMaintenanceEntry struct {
	runID         uuid.UUID
	class         retention.Class
	cutoffAt      time.Time
	affectedCount int64
	completedAt   time.Time
}

// RetentionMaintenanceAppender adapts retention's transaction-owned completed
// maintenance record to the sealed audit vocabulary. Affected rows include
// physical deletes and redacted tombstones; it cannot commit independently.
type RetentionMaintenanceAppender struct {
	appender *PostgresAppender
}

// NewRetentionMaintenanceAppender returns the production retention audit adapter.
func NewRetentionMaintenanceAppender() *RetentionMaintenanceAppender {
	return &RetentionMaintenanceAppender{appender: NewPostgresAppender()}
}

var _ retention.Appender = (*RetentionMaintenanceAppender)(nil)

// AppendRetentionMaintenance records a closed, server-attributed retention
// maintenance event in the same transaction as its affected rows and receipt.
// The retention service calls this adapter only when the batch affected at
// least one row; a successful no-op is represented by its maintenance receipt
// and health projection rather than the security audit log.
func (appender *RetentionMaintenanceAppender) AppendRetentionMaintenance(ctx context.Context, tx pgx.Tx, record retention.AuditRecord) error {
	if appender == nil || appender.appender == nil {
		return errors.New("retention audit appender is unavailable")
	}
	entry, err := NewRetentionMaintenanceCompleted(Server(), record)
	if err != nil {
		return err
	}
	return appender.appender.Append(ctx, tx, entry)
}

// NewRetentionMaintenanceCompleted constructs the only audit fact allowed for
// a completed retention batch. Affected rows can be physical deletes or
// redacted tombstones. The record contains no payload, actor, subject, or
// source material.
func NewRetentionMaintenanceCompleted(actor ServerActor, record retention.AuditRecord) (Entry, error) {
	if _, ok := actor.(serverActor); !ok {
		return nil, errors.New("audit server actor is invalid")
	}
	runID, err := parseCanonicalAuditUUID(record.RunID)
	if err != nil || !validRetentionClass(record.Class) || record.AffectedCount < 0 ||
		!validUTCTimestamp(record.CutoffAt) || !validUTCTimestamp(record.CompletedAt) ||
		record.CutoffAt.After(record.CompletedAt) {
		return nil, errors.New("retention maintenance audit entry is invalid")
	}
	return retentionMaintenanceEntry{
		runID: runID, class: record.Class, cutoffAt: record.CutoffAt,
		affectedCount: record.AffectedCount, completedAt: record.CompletedAt,
	}, nil
}

func (retentionMaintenanceEntry) auditEntry() {}

func validRetentionClass(class retention.Class) bool {
	switch class {
	case retention.RawInventoryEvidence, retention.NormalizedInventoryHistory,
		retention.AuditEvents, retention.TransientAuthDeviceState,
		retention.CommandOutput, retention.OperationDeliveryAttempts, retention.Operations, retention.CommandAnalytics,
		retention.EndpointLogDiagnostic, retention.EndpointLogAudit, retention.ADEMinimumRefusals:
		return true
	default:
		return false
	}
}

func validUTCTimestamp(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC
}
