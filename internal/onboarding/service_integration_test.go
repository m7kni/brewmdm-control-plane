package onboarding

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestChecklistReadsRealStateAndDismissesAtomicallyWithAudit(t *testing.T) {
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	ownerID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id) VALUES ($1) RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,r,false FROM person CROSS JOIN (VALUES ('auditor'),('owner')) AS roles(r)`, ownerID); err != nil {
		t.Fatal(err)
	}
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	session := auth.Session{UserID: ownerID.String(), Scope: authz.GeneralSession}
	view, err := service.Read(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	if view.DeviceEnrolled || view.ClaimApproved || view.PolicyActivated || view.NotificationSink || view.AdministratorInvited || view.IdentityConnected || view.Dismissed {
		t.Fatalf("new-instance checklist = %#v", view)
	}
	if err := service.Dismiss(ctx, session); err != nil {
		t.Fatal(err)
	}
	if err := service.Dismiss(ctx, session); err != nil {
		t.Fatalf("dismiss replay: %v", err)
	}
	view, err = service.Read(ctx, session)
	if err != nil || !view.Dismissed {
		t.Fatalf("dismissed checklist = %#v, %v", view, err)
	}
	var dismissals int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type = 'onboarding.dismissed' AND actor_user_id = $1`, ownerID).Scan(&dismissals); err != nil {
		t.Fatal(err)
	}
	if dismissals != 1 {
		t.Fatalf("dismissal audits = %d, want 1", dismissals)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `ALTER TABLE notification_sinks RENAME TO notification_sinks_unavailable`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Read(ctx, session); err == nil || errors.Is(err, ErrForbidden) {
		t.Fatalf("dependency failure = %v, want non-authorization error", err)
	}
}
