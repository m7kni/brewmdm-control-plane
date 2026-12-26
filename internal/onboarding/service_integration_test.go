package onboarding

import (
	"context"
	"errors"
	"os"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestChecklistReadsRealStateAndDismissesAtomicallyWithAudit(t *testing.T) {
	ctx := context.Background()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000040_endpoint_device.sql", "000000000060_policy.sql", "000000001672_policy_upgrade_safety.sql", "000000000070_oidc.sql", "000000000111_notification_catalogue.sql", "000000000112_notification_sinks.sql", "000000000149_onboarding_checklist.sql", "000000000150_audit_event_vocabulary.sql"} {
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- fixed test fixture list.
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	ownerID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id) VALUES ($1) RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, ownerID); err != nil {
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
