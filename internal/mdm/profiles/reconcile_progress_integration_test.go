package profiles

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
)

func TestProfileReconcileDeferralIsABareOutcome(t *testing.T) {
	if !IsReconcileDeferred(ErrReconcileDeferred) {
		t.Fatal("did not recognise the committed deferral")
	}
	other := errors.New("synthetic independent worker failure")
	for _, err := range []error{nil, other, fmt.Errorf("wrapped outcome: %w", ErrReconcileDeferred), errors.Join(ErrReconcileDeferred, other), deferralFixtureMatch{}} {
		if IsReconcileDeferred(err) {
			t.Fatal("non-deferral or wrapped outcome would hide a worker failure")
		}
	}
}

type deferralFixtureMatch struct{}

func (deferralFixtureMatch) Error() string { return "synthetic matching outcome" }
func (deferralFixtureMatch) Is(error) bool { return true }

func TestProfileReconcileStorageFailureDoesNotStarveNextAssignment(t *testing.T) {
	t.Parallel()
	h := startProfileSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pool := h.ApplicationPool()
	session := seedProfileOwner(ctx, t, h)
	service, err := NewService(NewPostgresStore(pool, audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	seed := func(enrolment uuid.UUID, key string) Delivery {
		t.Helper()
		setReleaseCapabilities(t, h, enrolment, releaseCapabilities)
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, enrolment); err != nil {
			t.Fatal(err)
		}
		delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), key)
		if err != nil {
			t.Fatal(err)
		}
		var awaitingReconcile bool
		if err := pool.QueryRow(ctx, `SELECT generation=$2 AND desired_route='imperative' AND transition_state='imperative_install_pending' AND effective_profile_id IS NULL AND profile_declaration_id IS NULL AND retry_after IS NULL FROM mdm_profile_assignments WHERE id=$1`, delivery.AssignmentID, delivery.Generation).Scan(&awaitingReconcile); err != nil {
			t.Fatal(err)
		}
		if !awaitingReconcile || delivery.CommandUUID == "" {
			t.Fatal("fixture must start with an imperative install, not a reconciled declarative assignment")
		}
		return delivery
	}
	failedEnrolment := seedProfileDeliveryTarget(ctx, t, h)
	failed := seed(failedEnrolment, "reconcile-progress-first")
	healthy := seed(seedProfileDeliveryTarget(ctx, t, h), "reconcile-progress-next")
	if failed.AssignmentID == healthy.AssignmentID {
		t.Fatal("fixture must have distinct assignments")
	}
	failedID, err := uuid.Parse(failed.AssignmentID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_profile_assignments SET updated_at=(SELECT updated_at FROM mdm_profile_assignments WHERE id=$2)-interval '1 second' WHERE id=$1`, failedID, healthy.AssignmentID); err != nil {
		t.Fatal(err)
	}

	// This audit write comes after the replacement receipt, generation and
	// old command retirement have been written provisionally. The sequence is
	// only a fixture witness: its increment survives the aborted write.
	const privateMarker = "synthetic-reconcile-private-row-detail"
	if _, err := h.MigrationPool().Exec(ctx, fmt.Sprintf(`
CREATE SEQUENCE fixture_reconcile_fault_hits;
GRANT USAGE ON SEQUENCE fixture_reconcile_fault_hits TO brewmdm_app;
CREATE FUNCTION fixture_reconcile_fault() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM nextval('fixture_reconcile_fault_hits');
    RAISE EXCEPTION '%s' USING DETAIL = NEW.assignment_id::text;
END;
$$;
CREATE TRIGGER fixture_reconcile_fault BEFORE INSERT ON mdm_profile_route_audit
    FOR EACH ROW WHEN (NEW.assignment_id = '%s'::uuid AND NEW.event_type = 'mdm.profile.route-reselected')
    EXECUTE FUNCTION fixture_reconcile_fault();`, privateMarker, failedID)); err != nil {
		t.Fatal(err)
	}

	failedEffects := func() string {
		t.Helper()
		var snapshot string
		// Only scheduling fields on the assignment may change after a refusal.
		err := pool.QueryRow(ctx, `SELECT jsonb_build_array(
    (SELECT to_jsonb(a)-'updated_at'-'retry_after' FROM mdm_profile_assignments a WHERE a.id=$1),
    (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id) FROM mdm_profile_intent_receipts r WHERE r.assignment_id=$1),
    (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.id) FROM mdm_profile_route_actions a WHERE a.assignment_id=$1),
    (SELECT jsonb_agg(to_jsonb(o) ORDER BY o.queue_id) FROM mdm_profile_command_ownership o WHERE o.assignment_id=$1),
    (SELECT jsonb_agg(to_jsonb(q) ORDER BY q.id) FROM mdm_enrolment_queue q WHERE q.enrolment_id=$2),
    (SELECT jsonb_agg(to_jsonb(d) ORDER BY d.id) FROM mdm_profile_deliveries d WHERE d.enrolment_id=$2),
    (SELECT jsonb_agg(to_jsonb(d) ORDER BY d.declaration_id) FROM mdm_declaration_assignments d WHERE d.enrolment_id=$2),
    (SELECT to_jsonb(m) FROM mdm_enrolment_declaration_manifests m WHERE m.enrolment_id=$2),
    (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.id) FROM mdm_profile_route_audit a WHERE a.assignment_id=$1),
    (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.id) FROM audit_events a WHERE a.subject_id=$1)
)::text`, failedID, failedEnrolment).Scan(&snapshot)
		if err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	before := failedEffects()
	assertFailedUnchanged := func() {
		t.Helper()
		if failedEffects() != before {
			t.Fatal("failed assignment changed generation, authority or effects")
		}
	}

	// Both ordinary assignments are now eligible for a declarative route.
	// Reconcile, not another upload or a device poll, must make the change.
	store := NewPostgresStore(pool, audit.NewPostgresAppender(), RoutingConfig{
		DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://assets.example.test",
	})
	reconcile := func() error {
		t.Helper()
		err := store.Reconcile(ctx)
		if err != nil {
			obstest.AssertNoLeaks(t, []byte(err.Error()), []byte(privateMarker), []byte(failed.AssignmentID), []byte(failedEnrolment.String()))
			var driverError *pgconn.PgError
			if errors.As(err, &driverError) {
				t.Error("reconcile exposed a PostgreSQL error, including row detail, to its caller")
			}
		}
		return err
	}
	advanced := func(original Delivery) bool {
		t.Helper()
		var ok bool
		err := pool.QueryRow(ctx, `SELECT EXISTS (
    SELECT 1 FROM mdm_profile_assignments a
    JOIN mdm_profile_intent_receipts prior ON prior.assignment_id=a.id AND prior.generation=$2
    JOIN mdm_profile_intent_receipts current_receipt ON current_receipt.id=a.authority_receipt_id
    JOIN mdm_profile_route_actions action ON action.assignment_id=a.id AND action.generation=a.generation
    JOIN mdm_profile_command_ownership ownership ON ownership.action_id=action.id AND ownership.generation=a.generation
    JOIN mdm_enrolment_queue q ON q.id=ownership.queue_id AND q.enrolment_id=a.enrolment_id
    JOIN mdm_commands command ON command.id=q.command_id
    WHERE a.id=$1 AND a.generation=$2+1 AND a.desired_route='declarative'
      AND a.transition_state='declarative_apply_pending' AND a.profile_declaration_id IS NOT NULL
      AND a.effective_profile_id IS NULL AND a.desired_present AND a.desired_profile_id=prior.desired_profile_id
      AND current_receipt.id<>prior.id AND current_receipt.assignment_id=a.id AND current_receipt.generation=a.generation
      AND current_receipt.desired_present AND current_receipt.desired_profile_id=prior.desired_profile_id
      AND current_receipt.authority=prior.authority AND current_receipt.actor_user_id=prior.actor_user_id
      AND current_receipt.actor_session_id=prior.actor_session_id
      AND current_receipt.authorised_profile_set_digest=prior.authorised_profile_set_digest
      AND action.action='declarative_apply' AND action.state='pending' AND action.declaration_id=a.profile_declaration_id
      AND q.state='queued' AND command.request_type='DeclarativeManagement'
)`, original.AssignmentID, original.Generation).Scan(&ok)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}

	if !IsReconcileDeferred(reconcile()) {
		t.Fatal("first pass must report the exact committed deferral outcome")
	}
	var hitOnce bool
	if err := h.MigrationPool().QueryRow(ctx, `SELECT is_called AND last_value=1 FROM fixture_reconcile_fault_hits`).Scan(&hitOnce); err != nil {
		t.Fatal(err)
	}
	if !hitOnce {
		t.Fatal("first reconcile did not reach the oldest assignment's audit-write fault exactly once")
	}
	assertFailedUnchanged()
	var deferred bool
	if err := pool.QueryRow(ctx, `SELECT retry_after IS NOT NULL AND retry_after>updated_at FROM mdm_profile_assignments WHERE id=$1`, failedID).Scan(&deferred); err != nil {
		t.Fatal(err)
	}
	if !deferred {
		t.Fatal("failed assignment's retry was not committed before returning the deferral")
	}
	if advanced(healthy) {
		t.Fatal("healthy assignment already advanced before the later passes")
	}

	// Leave the trigger installed. A later pass must produce genuine work on
	// the other assignment, not just return successfully from a no-op.
	passUntilAdvanced := func(want Delivery, failure string) {
		t.Helper()
		for range 3 {
			if err := reconcile(); err == nil && advanced(want) {
				return
			}
		}
		t.Fatal(failure)
	}
	passUntilAdvanced(healthy, "healthy assignment did not reconcile in later bounded passes with fault still installed")
	assertFailedUnchanged()

	if _, err := h.MigrationPool().Exec(ctx, `DROP TRIGGER fixture_reconcile_fault ON mdm_profile_route_audit`); err != nil {
		t.Fatal(err)
	}
	// Expire only the fixture's deadline so the recovery proof does not wait.
	if _, err := pool.Exec(ctx, `UPDATE mdm_profile_assignments SET retry_after=clock_timestamp()-interval '1 second' WHERE id=$1`, failedID); err != nil {
		t.Fatal(err)
	}
	passUntilAdvanced(failed, "previously failed assignment did not reconcile after the fault cleared and its retry expired")
}
