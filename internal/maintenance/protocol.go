package maintenance

import (
	"errors"
	"math"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	email "github.com/m7kni/brewmdm-protocol/go/email"
	endpointlogs "github.com/m7kni/brewmdm-protocol/go/endpointlogstream"
	limits "github.com/m7kni/brewmdm-protocol/go/maintenance"
)

var ErrInvalidRetentionConfiguration = errors.New("retention configuration is invalid")

// RetentionConfiguration carries the deployment-selected retention windows in
// the protocol's zero-is-indefinite, positive-days encoding. A zero compacted
// history setting intentionally disables destructive history cleanup, keeping
// the lossless normalized trend projection indefinitely.
type RetentionConfiguration struct {
	RawEvidenceDays      uint64
	CompactedHistoryDays uint64
}

// ProtocolRetentionConfiguration returns the versioned secure defaults: raw
// evidence expires after its policy window; compacted history is retained
// indefinitely until an explicit deployment duration is selected.
func ProtocolRetentionConfiguration() RetentionConfiguration {
	return RetentionConfiguration{
		RawEvidenceDays:      limits.RetentionMaintenanceV1RawEvidenceRetentionDays,
		CompactedHistoryDays: limits.RetentionMaintenanceV1CompactedHistoryDefaultRetentionDays,
	}
}

// NewRetentionPolicy validates protocol-encoded deployment selection and
// adapts it to retention's closed class API. No application numeric default is
// present: every value originates in the generated limits binding.
func NewRetentionPolicy(configuration RetentionConfiguration) (retention.Policy, error) {
	return NewRetentionPolicyWithBatches(configuration, limits.RetentionMaintenanceV1RetentionDeletionBatchSize, limits.RetentionMaintenanceV1TransientMaintenanceBatchSize)
}

// NewRetentionPolicyWithBatches applies the selected per-domain batch sizes to
// retention's bounded relation work. One retention selection covers raw and
// optional compacted history because they run under the same named scheduler
// domain; transient state remains separately selected.
func NewRetentionPolicyWithBatches(configuration RetentionConfiguration, retentionBatchSize, transientBatchSize uint64) (retention.Policy, error) {
	rawWindow, ok := retentionDuration(configuration.RawEvidenceDays)
	if !ok {
		return nil, ErrInvalidRetentionConfiguration
	}
	var compactedWindow time.Duration
	compactedEnabled := configuration.CompactedHistoryDays != limits.RetentionMaintenanceV1CompactedHistoryDefaultRetentionDays
	if compactedEnabled {
		compactedWindow, ok = retentionDuration(configuration.CompactedHistoryDays)
		if !ok {
			return nil, ErrInvalidRetentionConfiguration
		}
	}
	endpointLogDiagnosticWindow, endpointLogAuditWindow, ok := endpointLogRetentionWindows(
		endpointlogs.EndpointLogStreamV1DiagnosticRetentionSeconds,
		endpointlogs.EndpointLogStreamV1AuditRetentionSeconds,
	)
	if !ok {
		return nil, ErrInvalidRetentionConfiguration
	}
	rawBatch, ok := maintenanceBatchSize(retentionBatchSize)
	if !ok {
		return nil, ErrInvalidRetentionConfiguration
	}
	transientWindow, ok := maintenanceDuration(limits.RetentionMaintenanceV1TransientStateRetentionSeconds)
	if !ok {
		return nil, ErrInvalidRetentionConfiguration
	}
	transientBatch, ok := maintenanceBatchSize(transientBatchSize)
	if !ok {
		return nil, ErrInvalidRetentionConfiguration
	}
	deliveryAttemptWindow, ok := maintenanceDuration(email.EmailV1DeliveryAttemptRetentionSeconds)
	if !ok {
		return nil, ErrInvalidRetentionConfiguration
	}
	deliveryOutputWindow, ok := maintenanceDuration(email.EmailV1DeliveryOutputRetentionSeconds)
	if !ok {
		return nil, ErrInvalidRetentionConfiguration
	}
	operationWindow, ok := maintenanceDuration(email.EmailV1OperationRetentionSeconds)
	if !ok {
		return nil, ErrInvalidRetentionConfiguration
	}
	auditWindow, ok := maintenanceDuration(email.EmailV1AuditRetentionSeconds)
	if !ok {
		return nil, ErrInvalidRetentionConfiguration
	}
	return retentionPolicy{
		rawWindow: rawWindow, compactedWindow: compactedWindow, compactedEnabled: compactedEnabled,
		rawBatch: rawBatch, compactedBatch: rawBatch, transientWindow: transientWindow, transientBatch: transientBatch,
		deliveryAttemptWindow: deliveryAttemptWindow, deliveryOutputWindow: deliveryOutputWindow,
		operationWindow: operationWindow, auditWindow: auditWindow, operationBatch: rawBatch,
		endpointLogDiagnosticWindow: endpointLogDiagnosticWindow,
		endpointLogAuditWindow:      endpointLogAuditWindow,
	}, nil
}

// RetentionClasses returns the exact retention work enabled by a validated
// configuration. The default contains raw evidence only; compacted history is
// deliberately absent while its protocol setting is indefinite.
func RetentionClasses(configuration RetentionConfiguration) ([]retention.Class, error) {
	if _, err := NewRetentionPolicy(configuration); err != nil {
		return nil, err
	}
	classes := []retention.Class{retention.RawInventoryEvidence}
	if configuration.CompactedHistoryDays != limits.RetentionMaintenanceV1CompactedHistoryDefaultRetentionDays {
		classes = append(classes, retention.NormalizedInventoryHistory)
	}
	return append(classes,
		retention.CommandOutput,
		retention.OperationDeliveryAttempts,
		retention.Operations,
		retention.AuditEvents,
		retention.EndpointLogDiagnostic,
		retention.EndpointLogAudit,
	), nil
}

// ScheduleSettings contains one protocol-bounded cadence and batch selection
// for each named scheduler domain.
type ScheduleSettings struct {
	RetentionCadenceSeconds uint64
	RetentionBatchSize      uint64
	TransientCadenceSeconds uint64
	TransientBatchSize      uint64
	QuotaCadenceSeconds     uint64
	QuotaBatchSize          uint64
}

// ProtocolScheduleSettings returns the generated per-domain defaults.
func ProtocolScheduleSettings() ScheduleSettings {
	return ScheduleSettings{
		RetentionCadenceSeconds: limits.RetentionMaintenanceV1RetentionDeletionCadenceSeconds,
		RetentionBatchSize:      limits.RetentionMaintenanceV1RetentionDeletionBatchSize,
		TransientCadenceSeconds: limits.RetentionMaintenanceV1TransientMaintenanceCadenceSeconds,
		TransientBatchSize:      limits.RetentionMaintenanceV1TransientMaintenanceBatchSize,
		QuotaCadenceSeconds:     limits.RetentionMaintenanceV1QuotaMaintenanceCadenceSeconds,
		QuotaBatchSize:          limits.RetentionMaintenanceV1QuotaMaintenanceBatchSize,
	}
}

// ProtocolSchedules returns generated defaults for callers that do not expose
// configuration. Production startup should use NewProtocolSchedules.
func ProtocolSchedules() ([]Schedule, time.Duration, error) {
	return NewProtocolSchedules(ProtocolScheduleSettings())
}

// NewProtocolSchedules projects a validated deployment selection into the
// scheduler. No local numeric envelope exists: every accepted value is bounded
// by the generated protocol constants.
func NewProtocolSchedules(settings ScheduleSettings) ([]Schedule, time.Duration, error) {
	lease, ok := maintenanceDuration(limits.RetentionMaintenanceV1CursorLeaseSeconds)
	if !ok {
		return nil, 0, ErrInvalidConfiguration
	}
	retentionCadence, ok := maintenanceCadence(settings.RetentionCadenceSeconds)
	if !ok {
		return nil, 0, ErrInvalidConfiguration
	}
	retentionBatch, ok := maintenanceBatchSize(settings.RetentionBatchSize)
	if !ok {
		return nil, 0, ErrInvalidConfiguration
	}
	transientCadence, ok := maintenanceCadence(settings.TransientCadenceSeconds)
	if !ok {
		return nil, 0, ErrInvalidConfiguration
	}
	transientBatch, ok := maintenanceBatchSize(settings.TransientBatchSize)
	if !ok {
		return nil, 0, ErrInvalidConfiguration
	}
	quotaCadence, ok := maintenanceCadence(settings.QuotaCadenceSeconds)
	if !ok {
		return nil, 0, ErrInvalidConfiguration
	}
	quotaBatch, ok := maintenanceBatchSize(settings.QuotaBatchSize)
	if !ok {
		return nil, 0, ErrInvalidConfiguration
	}
	return []Schedule{
		{Domain: DomainRetention, Cadence: retentionCadence, BatchSize: retentionBatch},
		{Domain: DomainTransient, Cadence: transientCadence, BatchSize: transientBatch},
		{Domain: DomainQuota, Cadence: quotaCadence, BatchSize: quotaBatch},
	}, lease, nil
}

type retentionPolicy struct {
	rawWindow                   time.Duration
	compactedWindow             time.Duration
	compactedEnabled            bool
	rawBatch                    int
	compactedBatch              int
	transientWindow             time.Duration
	transientBatch              int
	deliveryAttemptWindow       time.Duration
	deliveryOutputWindow        time.Duration
	operationWindow             time.Duration
	auditWindow                 time.Duration
	operationBatch              int
	endpointLogDiagnosticWindow time.Duration
	endpointLogAuditWindow      time.Duration
}

func (policy retentionPolicy) Window(class retention.Class) (time.Duration, bool) {
	switch class {
	case retention.RawInventoryEvidence:
		return policy.rawWindow, true
	case retention.NormalizedInventoryHistory:
		return policy.compactedWindow, policy.compactedEnabled
	case retention.TransientAuthDeviceState:
		return policy.transientWindow, true
	case retention.CommandOutput:
		return policy.deliveryOutputWindow, true
	case retention.OperationDeliveryAttempts:
		return policy.deliveryAttemptWindow, true
	case retention.Operations:
		return policy.operationWindow, true
	case retention.AuditEvents:
		return policy.auditWindow, true
	case retention.EndpointLogDiagnostic:
		return policy.endpointLogDiagnosticWindow, true
	case retention.EndpointLogAudit:
		return policy.endpointLogAuditWindow, true
	default:
		return 0, false
	}
}

func (policy retentionPolicy) BatchSize(class retention.Class) (int, bool) {
	switch class {
	case retention.RawInventoryEvidence:
		return policy.rawBatch, true
	case retention.NormalizedInventoryHistory:
		return policy.compactedBatch, policy.compactedEnabled
	case retention.TransientAuthDeviceState:
		return policy.transientBatch, true
	case retention.CommandOutput, retention.OperationDeliveryAttempts, retention.Operations, retention.AuditEvents, retention.EndpointLogDiagnostic, retention.EndpointLogAudit:
		return policy.operationBatch, true
	default:
		return 0, false
	}
}

func endpointLogRetentionWindows(diagnosticSeconds, auditSeconds uint64) (time.Duration, time.Duration, bool) {
	diagnosticWindow, ok := maintenanceDuration(diagnosticSeconds)
	if !ok {
		return 0, 0, false
	}
	auditWindow, ok := maintenanceDuration(auditSeconds)
	if !ok {
		return 0, 0, false
	}
	return diagnosticWindow, auditWindow, true
}

func retentionDuration(days uint64) (time.Duration, bool) {
	if days < limits.RetentionMaintenanceV1RetentionConfigurationMinimumDays || days > limits.RetentionMaintenanceV1RetentionConfigurationMaximumDays || days > uint64(math.MaxInt64/int64(24*time.Hour)) {
		return 0, false
	}
	return time.Duration(days) * 24 * time.Hour, true // #nosec G115 -- upper bound was checked against Duration.
}

func maintenanceDuration(seconds uint64) (time.Duration, bool) {
	if seconds == 0 || seconds > uint64(math.MaxInt64/int64(time.Second)) {
		return 0, false
	}
	return time.Duration(seconds) * time.Second, true // #nosec G115 -- upper bound was checked against Duration.
}

func maintenanceInt(value uint64) (int, bool) {
	if value == 0 || value > uint64(math.MaxInt) {
		return 0, false
	}
	return int(value), true // #nosec G115 -- upper bound was checked above.
}

func maintenanceCadence(seconds uint64) (time.Duration, bool) {
	if seconds < limits.RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds || seconds > limits.RetentionMaintenanceV1MaintenanceCadenceMaximumSeconds {
		return 0, false
	}
	return maintenanceDuration(seconds)
}

func maintenanceBatchSize(value uint64) (int, bool) {
	if value < limits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum || value > limits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum {
		return 0, false
	}
	return maintenanceInt(value)
}
