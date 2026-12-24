package layercompose

import (
	"context"
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
)

func TestComposerSelectsTombstoneThenWithholdsConflictingGeneration(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	operator := layerSession(t, h, "operator")
	authoring := NewAuthoring(h.ApplicationPool(), nil, nil)
	key := "opaque/profile/com.example.mdm.test"
	first, err := authoring.Create(ctx, operator, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "one", AbsentKeys: []string{key}}, "composer-first-absent")
	if err != nil {
		t.Fatal(err)
	}
	worker := NewWorker(h.ApplicationPool(), nil, nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var status string
	var generation int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT status,accepted_generation FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&status, &generation); err != nil {
		t.Fatal(err)
	}
	if status != "selected" || generation != 1 {
		t.Fatalf("first tombstone outcome: %s g%d", status, generation)
	}
	var selected uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT source_assignment_id FROM mdm_layer_generation_entries WHERE enrolment_id=$1 AND generation=1 AND canonical_key=$2 AND desired='absent'`, e, key).Scan(&selected); err != nil {
		t.Fatal(err)
	}
	if selected != first.AssignmentID {
		t.Fatalf("winner %s, want %s", selected, first.AssignmentID)
	}
	// An imported historical second device claimant (the current authoring API
	// prevents this overlap) must still block the entire generation.
	other, actor, session := uuid.New(), uuid.MustParse(operator.UserID), uuid.MustParse(operator.ID)
	digest, fingerprint := sha256.Sum256([]byte("historical-layer-key")), sha256.Sum256([]byte("historical-layer-request"))
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,enrolment_id,display_name,current_revision,created_by_user_id,created_at) VALUES($1,'profile','device',$2,'historical',1,$3,clock_timestamp())`, other, e, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,absent_keys,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,1,'claim',$2,$3,$4,$5,$6,clock_timestamp())`, other, []string{key}, actor, session, digest[:], fingerprint[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id,assignment_id) VALUES('assignment',$1,$2)`, e, other); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var assignments, commands int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profile_assignments),(SELECT count(*) FROM mdm_profile_command_ownership)`).Scan(&assignments, &commands); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT status,accepted_generation FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&status, &generation); err != nil {
		t.Fatal(err)
	}
	if status != "conflict" || generation != 1 || assignments != 0 || commands != 0 {
		t.Fatalf("withheld outcome: %s g%d assignments=%d commands=%d", status, generation, assignments, commands)
	}
}
