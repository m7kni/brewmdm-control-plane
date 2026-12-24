package notification

import (
	"testing"

	"github.com/google/uuid"
)

func TestAuditBridgeMapsAutomationEvents(t *testing.T) {
	for _, test := range []struct {
		eventType, state string
		want             EventType
		ok               bool
	}{
		{"operation.target.terminal", "succeeded", OperationCompleted, true},
		{"operation.target.terminal", "failed", OperationFailed, true},
		{"operation.target.terminal", "cancelled", OperationFailed, false},
		{"mdm.enrolment.retired", "", EndpointUnenrolled, true},
		{"homebrew-inventory-observation-accepted", "advanced-changed", InventoryChanged, true},
		{"homebrew-inventory-observation-accepted", "advanced-unchanged", InventoryChanged, false},
		{"homebrew-inventory-observation-accepted", "baseline", InventoryChanged, false},
	} {
		got, ok := notificationEventForAudit(test.eventType, test.state)
		if ok != test.ok || (ok && got != test.want) {
			t.Errorf("notificationEventForAudit(%q,%q) = %q,%t want %q,%t", test.eventType, test.state, got, ok, test.want, test.ok)
		}
	}
}

func TestAuditSubjectsNameTheOperationDeviceAndEnrolment(t *testing.T) {
	endpoint, operation := uuid.New(), uuid.NewString()
	bridge := &AuditBridgeDispatcher{}
	subject, related := bridge.auditSubjects(t.Context(), OperationCompleted, &endpoint, &operation, nil, nil, nil, nil)
	if subject == nil || subject.Kind != SubjectOperation || subject.ID != operation || related == nil || related.Kind != SubjectDevice || related.ID != endpoint.String() {
		t.Fatalf("operation subjects = %+v %+v", subject, related)
	}
	subject, related = bridge.auditSubjects(t.Context(), InventoryChanged, &endpoint, nil, nil, nil, nil, nil)
	if subject == nil || subject.Kind != SubjectDevice || subject.ID != endpoint.String() || related != nil {
		t.Fatalf("inventory subjects = %+v %+v", subject, related)
	}
	receipt, enrolment := uuid.New(), uuid.NewString()
	subject, _ = bridge.auditSubjects(t.Context(), EndpointUnenrolled, &receipt, nil, &enrolment, nil, nil, nil)
	if subject == nil || subject.Kind != SubjectEnrolment || subject.ID != enrolment {
		t.Fatalf("unenrol subject = %+v, want the target enrolment %s and not the receipt %s", subject, enrolment, receipt)
	}
	if subject, _ = bridge.auditSubjects(t.Context(), EndpointUnenrolled, &receipt, nil, nil, nil, nil, nil); subject != nil {
		t.Fatalf("unenrol without a target enrolment named the receipt: %+v", subject)
	}
	if subject, related = bridge.auditSubjects(t.Context(), OperationFailed, &endpoint, nil, nil, nil, nil, nil); subject != nil || related != nil {
		t.Fatalf("operation event without an operation id has subjects %+v %+v", subject, related)
	}
	if subject, _ = bridge.auditSubjects(t.Context(), SensitiveValueRead, &endpoint, nil, nil, nil, nil, nil); subject != nil {
		t.Fatalf("event with no subject kind has subject %+v", subject)
	}
}
