package posture

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

// The authored restricted-apps check is added to an iOS policy only by
// authoredChecks, so exception validation must recognise it there. It answers
// before any database read, so no transaction is needed.
func TestExceptionValidationRecognisesAuthoredRestrictedAppsRule(t *testing.T) {
	ctx := context.Background()
	if known, err := inventoryRuleKnown(ctx, nil, IOSPolicy, "restricted-apps"); err != nil || !known {
		t.Fatalf("cohort validation known=%v err=%v, want the authored rule known", known, err)
	}
	if assigned, err := inventoryRuleAssigned(ctx, nil, IOSPolicy, uuid.New(), "restricted-apps"); err != nil || !assigned {
		t.Fatalf("device validation assigned=%v err=%v, want the authored rule accepted", assigned, err)
	}
	if known, err := inventoryRuleKnown(ctx, nil, MacOSPolicy, "restricted-apps"); err != nil || known {
		t.Fatalf("restricted-apps on macOS known=%v err=%v, want it unknown", known, err)
	}
}
