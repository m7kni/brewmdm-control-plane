package profiles

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

func TestProfileIntentPublishesCentralAuditAndOutbox(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "central-audit-profile")
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events event JOIN outbox_events outbox ON outbox.payload = jsonb_build_object('auditEventId',event.id::text)
WHERE event.subject_id=$1 AND event.actor_user_id=$2 AND event.actor_device_id IS NULL
AND event.event_type IN ('mdm.profile.intent-saved','mdm.profile.route-selected')
AND event.data = '{"schemaVersion":1,"generation":1,"route":"imperative"}'::jsonb`, delivery.AssignmentID, session.UserID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("central profile intent audit/outbox pairs=%d, want 2", count)
	}
	updated := strings.Replace(validProfileXML(), "Example profile", "Updated profile", 1)
	if updated == validProfileXML() {
		t.Fatal("replacement fixture did not change")
	}
	replacement, err := service.Upload(ctx, session, enrolment.String(), []byte(updated), "central-audit-replacement")
	if err != nil {
		t.Fatal(err)
	}
	if replacement.Generation != 2 {
		t.Fatalf("replacement generation=%d", replacement.Generation)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events event JOIN outbox_events outbox ON outbox.payload=jsonb_build_object('auditEventId',event.id::text)
WHERE event.subject_id=$1 AND event.actor_user_id IS NULL AND event.actor_device_id IS NULL
AND event.event_type='mdm.profile.generation-retired'
AND event.data='{"schemaVersion":1,"generation":1,"route":"imperative"}'::jsonb`, delivery.AssignmentID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("retired generation central audit/outbox pairs=%d, want 1", count)
	}
}

func TestProfileAuditOutboxFailureRollsBackEntireIntent(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `REVOKE INSERT ON outbox_events FROM brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	_, err = service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "failed-outbox-profile")
	var denied *pgconn.PgError
	if !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatalf("expected outbox permission failure: %v", err)
	}
	var effects int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
(SELECT count(*) FROM mdm_profiles)+(SELECT count(*) FROM mdm_profile_assignments)+
(SELECT count(*) FROM mdm_profile_intent_receipts)+(SELECT count(*) FROM mdm_profile_route_audit)+
(SELECT count(*) FROM audit_events)+(SELECT count(*) FROM outbox_events)+
(SELECT count(*) FROM mdm_commands)+(SELECT count(*) FROM mdm_profile_deliveries)`).Scan(&effects); err != nil {
		t.Fatal(err)
	}
	if effects != 0 {
		t.Fatalf("outbox failure left %d committed effects", effects)
	}
}
