package layercompose

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func TestLayerConflictWithholdsUnrelatedRevocationAndPreservesDelivery(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	session := layerSession(t, h, "admin")
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), validator, nil)
	p, err := a.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "active", ProfileRaw: q4Profile()}, "conflict-first-profile")
	if err != nil {
		t.Fatal(err)
	}
	conflictKey := "opaque/profile/com.example.tied"
	if _, err := a.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "first tie", AbsentKeys: []string{conflictKey}}, "conflict-first-tie"); err != nil {
		t.Fatal(err)
	}
	worker := NewWorker(h.ApplicationPool(), profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	// Historical duplicated claim is admitted in SQL to probe fail-closed
	// composition, not by bypassing the authoring API in production.
	other, actor, sid := uuid.New(), uuid.MustParse(session.UserID), uuid.MustParse(session.ID)
	digest, fingerprint := sha256.Sum256([]byte("historical-conflict-key")), sha256.Sum256([]byte("historical-conflict-request"))
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,enrolment_id,display_name,current_revision,created_by_user_id,created_at) VALUES($1,'profile','device',$2,'old',1,$3,clock_timestamp())`, other, e, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,absent_keys,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,1,'claim',$2,$3,$4,$5,$6,clock_timestamp())`, other, []string{conflictKey}, actor, sid, digest[:], fingerprint[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id,assignment_id) VALUES('assignment',$1,$2)`, e, other); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Revise(ctx, session, p.AssignmentID, RevisionInput{State: "retracted"}, "conflict-revoke-profile"); err != nil {
		t.Fatal(err)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var status string
	var generation int64
	var changes []byte
	var present bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT head.status,head.accepted_generation,evaluation.withheld_changes,assignment.desired_present FROM mdm_layer_device_state head JOIN mdm_layer_evaluations evaluation ON evaluation.id=head.latest_evaluation_id JOIN mdm_profile_assignments assignment ON assignment.enrolment_id=head.enrolment_id WHERE head.enrolment_id=$1`, e).Scan(&status, &generation, &changes, &present); err != nil {
		t.Fatal(err)
	}
	if status != "conflict" || generation != 1 || !present || !containsRevocation(changes) {
		t.Fatalf("withheld revoke: status=%s generation=%d present=%t changes=%s", status, generation, present, changes)
	}
	// Retracting the tied historical source resolves the unrelated conflict;
	// the previously withheld removal must now enter the device-evidence pipe.
	newDigest, newFingerprint := sha256.Sum256([]byte("historical-tie-retracted")), sha256.Sum256([]byte("historical-tie-retract-request"))
	tx, err = h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,2,'retracted',$2,$3,$4,$5,clock_timestamp())`, other, actor, sid, newDigest[:], newFingerprint[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_layer_assignments SET current_revision=2 WHERE id=$1`, other); err != nil {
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
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT head.status,head.accepted_generation,evaluation.withheld_changes,assignment.desired_present FROM mdm_layer_device_state head JOIN mdm_layer_evaluations evaluation ON evaluation.id=head.latest_evaluation_id JOIN mdm_profile_assignments assignment ON assignment.enrolment_id=head.enrolment_id WHERE head.enrolment_id=$1`, e).Scan(&status, &generation, &changes, &present); err != nil {
		t.Fatal(err)
	}
	if status != "selected" || generation != 2 || present || string(changes) != "[]" {
		t.Fatalf("cleared conflict did not deliver withdrawal: status=%s generation=%d present=%t withheld=%s", status, generation, present, changes)
	}
}

func containsRevocation(raw []byte) bool {
	var changes []WithheldChange
	if json.Unmarshal(raw, &changes) != nil {
		return false
	}
	for _, change := range changes {
		if change.Kind == "revocation" {
			return true
		}
	}
	return false
}
