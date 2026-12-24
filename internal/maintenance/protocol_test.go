package maintenance

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	email "github.com/m7kni/brewmdm-protocol/go/email"
	endpointlogs "github.com/m7kni/brewmdm-protocol/go/endpointlogstream"
	limits "github.com/m7kni/brewmdm-protocol/go/maintenance"
)

func TestProtocolRetentionDefaultsKeepCompactedHistoryIndefinitely(t *testing.T) {
	configuration := ProtocolRetentionConfiguration()
	policy, err := NewRetentionPolicy(configuration)
	if err != nil {
		t.Fatalf("NewRetentionPolicy(default): %v", err)
	}
	wantRawWindow, ok := retentionDuration(limits.RetentionMaintenanceV1RawEvidenceRetentionDays)
	if !ok {
		t.Fatal("generated raw retention duration is invalid")
	}
	rawWindow, rawEnabled := policy.Window(retention.RawInventoryEvidence)
	if !rawEnabled || rawWindow != wantRawWindow {
		t.Fatalf("raw default window=%s enabled=%t", rawWindow, rawEnabled)
	}
	if _, enabled := policy.Window(retention.NormalizedInventoryHistory); enabled {
		t.Fatal("default compacted history must remain indefinitely retained")
	}
	wantTransientWindow, ok := maintenanceDuration(limits.RetentionMaintenanceV1TransientStateRetentionSeconds)
	if !ok {
		t.Fatal("generated transient retention duration is invalid")
	}
	transientWindow, transientEnabled := policy.Window(retention.TransientAuthDeviceState)
	if !transientEnabled || transientWindow != wantTransientWindow {
		t.Fatalf("transient default window=%s enabled=%t", transientWindow, transientEnabled)
	}
	classes, err := RetentionClasses(configuration)
	wantClasses := []retention.Class{
		retention.RawInventoryEvidence,
		retention.CommandOutput,
		retention.OperationDeliveryAttempts,
		retention.Operations,
		retention.AuditEvents,
		retention.EndpointLogDiagnostic,
		retention.EndpointLogAudit,
	}
	if err != nil || !equalRetentionClasses(classes, wantClasses) {
		t.Fatalf("default retention classes=%v err=%v", classes, err)
	}
}

func TestEmailRetentionClassesUseOnlyGeneratedEmailLimits(t *testing.T) {
	policy, err := NewRetentionPolicy(ProtocolRetentionConfiguration())
	if err != nil {
		t.Fatalf("NewRetentionPolicy: %v", err)
	}
	for _, assertion := range []struct {
		class   retention.Class
		seconds uint64
	}{
		{retention.CommandOutput, email.EmailV1DeliveryOutputRetentionSeconds},
		{retention.OperationDeliveryAttempts, email.EmailV1DeliveryAttemptRetentionSeconds},
		{retention.Operations, email.EmailV1OperationRetentionSeconds},
		{retention.AuditEvents, email.EmailV1AuditRetentionSeconds},
		{retention.EndpointLogDiagnostic, endpointlogs.EndpointLogStreamV1DiagnosticRetentionSeconds},
		{retention.EndpointLogAudit, endpointlogs.EndpointLogStreamV1AuditRetentionSeconds},
	} {
		want, ok := maintenanceDuration(assertion.seconds)
		if !ok {
			t.Fatalf("generated retention duration is invalid for %s", assertion.class)
		}
		got, enabled := policy.Window(assertion.class)
		if !enabled || got != want {
			t.Fatalf("retention window for %s = %s enabled=%t, want %s", assertion.class, got, enabled, want)
		}
	}
}

func TestEndpointLogRetentionWindowConversionValidatesEachLimit(t *testing.T) {
	diagnosticWindow, auditWindow, ok := endpointLogRetentionWindows(
		endpointlogs.EndpointLogStreamV1DiagnosticRetentionSeconds,
		endpointlogs.EndpointLogStreamV1AuditRetentionSeconds,
	)
	if !ok {
		t.Fatal("generated endpoint-log retention windows are invalid")
	}
	wantDiagnostic, ok := maintenanceDuration(endpointlogs.EndpointLogStreamV1DiagnosticRetentionSeconds)
	if !ok || diagnosticWindow != wantDiagnostic {
		t.Fatalf("diagnostic endpoint-log window=%s, want %s", diagnosticWindow, wantDiagnostic)
	}
	wantAudit, ok := maintenanceDuration(endpointlogs.EndpointLogStreamV1AuditRetentionSeconds)
	if !ok || auditWindow != wantAudit {
		t.Fatalf("audit endpoint-log window=%s, want %s", auditWindow, wantAudit)
	}

	if _, _, ok := endpointLogRetentionWindows(0, endpointlogs.EndpointLogStreamV1AuditRetentionSeconds); ok {
		t.Fatal("accepted invalid diagnostic endpoint-log retention window")
	}
	if _, _, ok := endpointLogRetentionWindows(endpointlogs.EndpointLogStreamV1DiagnosticRetentionSeconds, 0); ok {
		t.Fatal("accepted invalid audit endpoint-log retention window")
	}
}

func equalRetentionClasses(got, want []retention.Class) bool {
	if len(got) != len(want) {
		return false
	}
	for index := range got {
		if got[index] != want[index] {
			return false
		}
	}
	return true
}

func TestRetentionConfigurationAcceptsOnlyProtocolEncodedDurations(t *testing.T) {
	configuration := ProtocolRetentionConfiguration()
	configuration.CompactedHistoryDays = limits.RetentionMaintenanceV1RetentionConfigurationMinimumDays
	policy, err := NewRetentionPolicy(configuration)
	if err != nil {
		t.Fatalf("NewRetentionPolicy(finite compacted history): %v", err)
	}
	wantCompactedWindow, ok := retentionDuration(configuration.CompactedHistoryDays)
	if !ok {
		t.Fatal("generated compacted retention duration is invalid")
	}
	window, enabled := policy.Window(retention.NormalizedInventoryHistory)
	if !enabled || window != wantCompactedWindow {
		t.Fatalf("finite compacted window=%s enabled=%t", window, enabled)
	}
	configuration.RawEvidenceDays = limits.RetentionMaintenanceV1CompactedHistoryDefaultRetentionDays
	if _, err := NewRetentionPolicy(configuration); err == nil {
		t.Fatal("accepted indefinite raw evidence")
	}
	configuration = ProtocolRetentionConfiguration()
	configuration.CompactedHistoryDays = limits.RetentionMaintenanceV1RetentionConfigurationMaximumDays + limits.RetentionMaintenanceV1RetentionConfigurationMinimumDays
	if _, err := NewRetentionPolicy(configuration); err == nil {
		t.Fatal("accepted compacted history duration above protocol maximum")
	}
}

func TestProtocolSchedulesExposeEachNamedDomain(t *testing.T) {
	schedules, lease, err := ProtocolSchedules()
	wantLease, ok := maintenanceDuration(limits.RetentionMaintenanceV1CursorLeaseSeconds)
	if !ok {
		t.Fatal("generated cursor lease is invalid")
	}
	if err != nil || lease != wantLease {
		t.Fatalf("ProtocolSchedules lease=%s schedules=%v err=%v", lease, schedules, err)
	}
	if len(schedules) != len([]Domain{DomainRetention, DomainTransient, DomainQuota}) {
		t.Fatalf("named schedule count=%d", len(schedules))
	}
	seen := map[Domain]bool{}
	for _, schedule := range schedules {
		seen[schedule.Domain] = true
		if schedule.Cadence <= 0 || schedule.BatchSize <= 0 {
			t.Fatalf("invalid protocol schedule=%+v", schedule)
		}
	}
	for _, domain := range []Domain{DomainRetention, DomainTransient, DomainQuota} {
		if !seen[domain] {
			t.Fatalf("missing named domain %q", domain)
		}
	}
}

func TestConfiguredSchedulesUseProtocolBoundedDomainSelections(t *testing.T) {
	settings := ProtocolScheduleSettings()
	settings.TransientCadenceSeconds = limits.RetentionMaintenanceV1MaintenanceCadenceMaximumSeconds
	settings.QuotaBatchSize = limits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum
	schedules, _, err := NewProtocolSchedules(settings)
	if err != nil {
		t.Fatalf("NewProtocolSchedules: %v", err)
	}
	for _, schedule := range schedules {
		switch schedule.Domain {
		case DomainTransient:
			wantCadence, ok := maintenanceCadence(settings.TransientCadenceSeconds)
			if !ok {
				t.Fatal("selected transient cadence is invalid")
			}
			if schedule.Cadence != wantCadence {
				t.Fatalf("transient cadence=%s", schedule.Cadence)
			}
		case DomainQuota:
			wantBatch, ok := maintenanceBatchSize(settings.QuotaBatchSize)
			if !ok {
				t.Fatal("selected quota batch is invalid")
			}
			if schedule.BatchSize != wantBatch {
				t.Fatalf("quota batch=%d", schedule.BatchSize)
			}
		}
	}
}

func TestConfiguredRetentionBatchesReachRetentionPolicy(t *testing.T) {
	policy, err := NewRetentionPolicyWithBatches(
		ProtocolRetentionConfiguration(),
		limits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum,
		limits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum,
	)
	if err != nil {
		t.Fatalf("NewRetentionPolicyWithBatches: %v", err)
	}
	wantRawBatch, ok := maintenanceBatchSize(limits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum)
	if !ok {
		t.Fatal("generated maximum maintenance batch is invalid")
	}
	if batch, enabled := policy.BatchSize(retention.RawInventoryEvidence); !enabled || batch != wantRawBatch {
		t.Fatalf("raw retention batch=%d enabled=%t", batch, enabled)
	}
	wantTransientBatch, ok := maintenanceBatchSize(limits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum)
	if !ok {
		t.Fatal("generated minimum maintenance batch is invalid")
	}
	if batch, enabled := policy.BatchSize(retention.TransientAuthDeviceState); !enabled || batch != wantTransientBatch {
		t.Fatalf("transient retention batch=%d enabled=%t", batch, enabled)
	}
}
