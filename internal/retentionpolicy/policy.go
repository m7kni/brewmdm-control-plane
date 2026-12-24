// Package retentionpolicy owns the closed, stated per-data-class retention
// policy. It never deletes retained data; it supplies bounded windows to the
// existing retention worker.
package retentionpolicy

import (
	"errors"
	"math"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	limits "github.com/m7kni/brewmdm-protocol/go/maintenance"
)

var (
	ErrInvalidPolicy                  = errors.New("retention policy is invalid")
	ErrUnknownClass                   = errors.New("retention class is unknown")
	ErrForbidden                      = errors.New("retention policy change is forbidden")
	ErrConflict                       = errors.New("retention policy revision conflicts")
	ErrShorteningConfirmationRequired = errors.New("retention shortening requires explicit confirmation")
	ErrUnavailable                    = errors.New("retention policy is unavailable")
)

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
)

type Bound struct {
	Class            Class
	DisplayName      string
	MinimumDays      uint64
	MaximumDays      uint64
	AuditFloorDays   uint64
	UnboundedAllowed bool
}

var catalogue = []Bound{
	{RawInventoryEvidence, "Raw inventory evidence", 1, 36500, 0, false},
	{CommandOutput, "Command output", 1, 365, 0, false},
	{NormalizedInventoryHistory, "Normalized inventory history", 1, 36500, 0, true},
	{AuditEvents, "Audit events", 365, 36500, 365, true},
	{TransientAuthDeviceState, "Transient authentication and device state", 1, 30, 0, false},
	{OperationDeliveryAttempts, "Operation delivery attempts", 1, 365, 0, false},
	{Operations, "Operations", 30, 36500, 0, true},
	{CommandAnalytics, "Command analytics", 1, 36500, 0, true},
	{EndpointLogDiagnostic, "Diagnostic endpoint logs", 1, 30, 0, false},
	{EndpointLogAudit, "Audit endpoint logs", 365, 36500, 365, true},
}

func Catalogue() []Bound { return append([]Bound(nil), catalogue...) }

func boundFor(class Class) (Bound, bool) {
	for _, bound := range catalogue {
		if bound.Class == class {
			return bound, true
		}
	}
	return Bound{}, false
}

func ValidSelection(class Class, retentionDays *uint64) bool {
	bound, ok := boundFor(class)
	if !ok {
		return false
	}
	if retentionDays == nil {
		return bound.UnboundedAllowed
	}
	minimum := max(bound.MinimumDays, bound.AuditFloorDays)
	return *retentionDays >= minimum && *retentionDays <= bound.MaximumDays
}

type Item struct {
	Class            Class   `json:"class"`
	DisplayName      string  `json:"displayName"`
	RetentionDays    *uint64 `json:"retentionDays"`
	MinimumDays      uint64  `json:"minimumDays"`
	MaximumDays      uint64  `json:"maximumDays"`
	AuditFloorDays   uint64  `json:"auditFloorDays"`
	UnboundedAllowed bool    `json:"unboundedAllowed"`
}

type Policy struct {
	Revision  uint64    `json:"revision"`
	Items     []Item    `json:"items"`
	UpdatedAt time.Time `json:"updatedAt"`
}

func (policy Policy) Item(class Class) Item {
	for _, item := range policy.Items {
		if item.Class == class {
			return item
		}
	}
	return Item{}
}

type Snapshot struct {
	revision uint64
	days     map[Class]*uint64
	batch    int
}

func NewSnapshot(revision uint64, values map[Class]*uint64) (Snapshot, error) {
	if revision == 0 || revision > math.MaxInt64 || len(values) == 0 {
		return Snapshot{}, ErrInvalidPolicy
	}
	copyValues := make(map[Class]*uint64, len(values))
	for class, value := range values {
		if !ValidSelection(class, value) {
			return Snapshot{}, ErrInvalidPolicy
		}
		if value != nil {
			copied := *value
			copyValues[class] = &copied
		} else {
			copyValues[class] = nil
		}
	}
	return Snapshot{revision: revision, days: copyValues, batch: int(limits.RetentionMaintenanceV1RetentionDeletionBatchSize)}, nil
}

// ADE refusals are an execution class, not another owner-selectable policy.
func snapshotPolicyClass(class retention.Class) Class {
	if class == retention.ADEMinimumRefusals {
		return TransientAuthDeviceState
	}
	return Class(class)
}

func (snapshot Snapshot) Window(class retention.Class) (time.Duration, bool) {
	days, exists := snapshot.days[snapshotPolicyClass(class)]
	if !exists || days == nil || *days > uint64(math.MaxInt64/(24*time.Hour)) {
		return 0, false
	}
	return time.Duration(*days) * 24 * time.Hour, true
}

func (snapshot Snapshot) BatchSize(class retention.Class) (int, bool) {
	_, exists := snapshot.days[snapshotPolicyClass(class)]
	return snapshot.batch, exists && snapshot.batch > 0
}

func (policy Policy) Snapshot() (Snapshot, error) {
	values := make(map[Class]*uint64, len(policy.Items))
	for _, item := range policy.Items {
		values[item.Class] = item.RetentionDays
	}
	return NewSnapshot(policy.Revision, values)
}
