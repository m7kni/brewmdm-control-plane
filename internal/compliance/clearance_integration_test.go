package compliance

import (
	"context"
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

func TestBreachClearanceReviewRevision(t *testing.T) {
	t.Parallel()
	h := startComplianceSchema(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	owner := seedComplianceOwner(ctx, t, h, "owner", "general", "active", "live")
	admin := seedComplianceOwner(ctx, t, h, "admin", "general", "active", "live")
	auditor := seedComplianceOwner(ctx, t, h, "auditor", "general", "active", "live")
	service := NewService(pool, audit.NewPostgresAppender())
	clearance, ok := any(service).(interface {
		ClearBreach(context.Context, auth.Session, string, string, string) error
	})
	if !ok {
		t.Fatal("Homebrew compliance cannot clear a reviewed breach")
	}

	for _, tc := range []struct {
		name   string
		clean  bool
		status string
		actor  auth.Session
	}{
		{"with clean report", true, "compliant", owner},
		{"without clean report", false, "not-evaluated", admin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			device := seedComplianceDevice(ctx, t, h, owner.UserID)
			older := seedComplianceReport(ctx, t, h, device, "containment-breach")
			reviewed := seedComplianceReport(ctx, t, h, device, "containment-unknown")
			latest := reviewed
			if tc.clean {
				latest = seedComplianceReport(ctx, t, h, device, "executed-contained")
			}
			_, err := pool.Exec(ctx, `
				INSERT INTO device_homebrew_compliance_state(
					device_id, status, first_violation_at, last_violation_at, latest_execution_id, latest_outcome, updated_at
				)
				SELECT $1, 'non-compliant', older.accepted_at, reviewed.accepted_at, latest.execution_id, latest.outcome, latest.accepted_at
				FROM homebrew_containment_reports older
				JOIN homebrew_containment_reports reviewed USING (device_id)
				JOIN homebrew_containment_reports latest USING (device_id)
				WHERE older.device_id=$1 AND older.execution_id=$2 AND reviewed.execution_id=$3 AND latest.execution_id=$4`,
				device, older, reviewed, latest)
			if err != nil {
				t.Fatal(err)
			}

			const reason = "Package inventory reviewed by the operator"
			if err := clearance.ClearBreach(ctx, auditor, device, reviewed, reason); !errors.Is(err, ErrForbidden) {
				t.Fatalf("auditor received %v", err)
			}
			if err := clearance.ClearBreach(ctx, tc.actor, device, reviewed, "  "); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("invalid reason received %v", err)
			}
			if err := clearance.ClearBreach(ctx, tc.actor, device, older, reason); !errors.Is(err, ErrConflict) {
				t.Fatalf("outdated review received %v", err)
			}
			if err := clearance.ClearBreach(ctx, tc.actor, device, reviewed, reason); err != nil {
				t.Fatal(err)
			}
			got, err := service.Read(ctx, tc.actor, device)
			if err != nil || got.Status != tc.status || got.LatestViolation != nil || got.LastViolationAt != nil {
				t.Fatalf("clearance did not produce %s: %v, status %s", tc.status, err, got.Status)
			}
			var savedActor, savedReason, savedExecution string
			if err := pool.QueryRow(ctx, `
				SELECT actor_user_id::text, reason, execution_id::text FROM homebrew_containment_clearances WHERE device_id=$1`, device).
				Scan(&savedActor, &savedReason, &savedExecution); err != nil || savedActor != tc.actor.UserID || savedReason != reason || savedExecution != reviewed {
				t.Fatalf("clearance attribution was not retained: %v", err)
			}
			var recorded int
			if err := pool.QueryRow(ctx, `
				SELECT count(*) FROM audit_events
				WHERE subject_id=$1 AND actor_user_id=$2 AND event_type='homebrew.containment-cleared'
				AND data->>'executionId'=$3 AND data->>'status'=$4`, device, tc.actor.UserID, reviewed, tc.status).
				Scan(&recorded); err != nil || recorded != 1 {
				t.Fatalf("expected one clearance audit event: count=%d, %v", recorded, err)
			}
		})
	}
}
