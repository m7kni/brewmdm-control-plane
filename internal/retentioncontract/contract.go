// Package retentioncontract holds the transaction-bound retention audit contract
// without depending on retention execution or the sealed audit implementation.
package retentioncontract

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Class identifies a retention class. A class is distinct from a database
// relation: this preserves the boundary between raw payloads, command output,
// normalized history/audit, and short-lived authority artifacts.
type Class string

const (
	RawInventoryEvidence       Class = "raw-inventory-evidence"
	CommandOutput              Class = "command-output"
	NormalizedInventoryHistory Class = "normalized-inventory-history"
	AuditEvents                Class = "audit-events"
	TransientAuthDeviceState   Class = "transient-auth-device-state"
	OperationDeliveryAttempts  Class = "operation-delivery-attempts"
	Operations                 Class = "operations"
	CommandAnalytics           Class = "command-analytics"
	EndpointLogDiagnostic      Class = "endpoint-log-diagnostic"
	EndpointLogAudit           Class = "endpoint-log-audit"
	ADEMinimumRefusals         Class = "ade-minimum-refusals"
)

// AuditRecord contains only a receipt identity, class, timestamps and an
// affected-row count. It intentionally cannot carry a raw payload or
// inventory facts; affected rows include physical deletes and redactions.
type AuditRecord struct {
	RunID         string
	Class         Class
	CutoffAt      time.Time
	AffectedCount int64
	CompletedAt   time.Time
}

// Appender binds deletion evidence to the same transaction as the deletion.
// The audit package implements it with RetentionMaintenanceAppender.
type Appender interface {
	AppendRetentionMaintenance(context.Context, pgx.Tx, AuditRecord) error
}
