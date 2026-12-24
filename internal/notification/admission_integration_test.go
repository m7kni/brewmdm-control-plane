package notification

import (
	"testing"
)

// Each class stops at its own ceiling, so every class above it keeps its
// reserve, and the security class is bounded too.
func TestAdmissionClassesKeepTheirReserves(t *testing.T) {
	t.Parallel()
	ctx, h := newEmergencyHarness(t, 0, EmergencyAccessUsed, MDMCommandFailed, EndpointStoppedReporting)
	for _, step := range []struct {
		name                     string
		admitted                 int
		routine, alarm, security bool
	}{
		{"one below the routine ceiling", admissionCeiling(admitRoutine) - 1, true, true, true},
		{"at the routine ceiling", admissionCeiling(admitRoutine), false, true, true},
		{"at the alarm ceiling", admissionCeiling(admitAlarm), false, false, true},
		{"at the security ceiling", admissionCeiling(admitSecurity), false, false, false},
	} {
		for event, want := range map[EventType]bool{MDMCommandFailed: step.routine, EndpointStoppedReporting: step.alarm, EmergencyAccessUsed: step.security} {
			fillRateWindows(ctx, t, h.pool, step.admitted)
			if got := publishOutcome(ctx, t, h, event); got != want {
				t.Errorf("%s: %s admitted=%t, want %t", step.name, event, got, want)
			}
		}
	}
}

func TestEveryCataloguedEventHasAnAdmissionClass(t *testing.T) {
	for event := range cataloguedEvents {
		if class := eventAdmission[event]; class < admitRoutine || class > admitSecurity {
			t.Errorf("%s has no admission class", event)
		}
	}
	for event := range eventAdmission {
		if !KnownEvent(event) {
			t.Errorf("admission names %s, which is not catalogued", event)
		}
	}
	// The security reserve is only worth having while nothing the fleet,
	// a job or an API client does in volume can use it.
	want := map[EventType]bool{EmergencyAccessUsed: true, EmergencyAccessDenied: true, SensitiveRevealBurst: true}
	for event, class := range eventAdmission {
		if (class == admitSecurity) != want[event] {
			t.Errorf("%s security class = %t, want %t", event, class == admitSecurity, want[event])
		}
	}
	for _, event := range []EventType{MDMCommandCompleted, MDMCommandFailed, InventoryChanged, GroupMemberJoined, GroupMemberLeft, OperationCompleted, OperationFailed} {
		if eventAdmission[event] != admitRoutine {
			t.Errorf("%s is produced in volume and must be routine", event)
		}
	}
}
