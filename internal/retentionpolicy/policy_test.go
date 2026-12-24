package retentionpolicy

import (
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/retention"
)

func TestCatalogueEnforcesBoundsAndAuditFloors(t *testing.T) {
	tests := []struct {
		class Class
		value *uint64
		ok    bool
	}{
		{RawInventoryEvidence, days(1), true},
		{RawInventoryEvidence, days(0), false},
		{AuditEvents, days(364), false},
		{AuditEvents, days(365), true},
		{EndpointLogAudit, days(364), false},
		{EndpointLogDiagnostic, days(31), false},
		{NormalizedInventoryHistory, nil, true},
		{TransientAuthDeviceState, nil, false},
		{Class("unknown"), days(30), false},
	}
	for _, test := range tests {
		if got := ValidSelection(test.class, test.value); got != test.ok {
			t.Errorf("ValidSelection(%q, %v) = %t, want %t", test.class, test.value, got, test.ok)
		}
	}
}

func TestSnapshotSuppliesPerClassPruningWindowsAndRejectsUnknownClasses(t *testing.T) {
	snapshot, err := NewSnapshot(7, map[Class]*uint64{
		RawInventoryEvidence:       days(14),
		NormalizedInventoryHistory: nil,
		AuditEvents:                days(730),
	})
	if err != nil {
		t.Fatalf("NewSnapshot() error = %v", err)
	}
	if got, ok := snapshot.Window(retention.RawInventoryEvidence); !ok || got != 14*24*time.Hour {
		t.Fatalf("raw window = %v, %t", got, ok)
	}
	if _, ok := snapshot.Window(retention.NormalizedInventoryHistory); ok {
		t.Fatal("unbounded history unexpectedly supplied a pruning window")
	}
	if got, ok := snapshot.Window(retention.AuditEvents); !ok || got != 730*24*time.Hour {
		t.Fatalf("audit window = %v, %t", got, ok)
	}
	if _, ok := snapshot.Window(retention.Class("unknown")); ok {
		t.Fatal("unknown class unexpectedly supplied a pruning window")
	}
}

func days(value uint64) *uint64 { return &value }
