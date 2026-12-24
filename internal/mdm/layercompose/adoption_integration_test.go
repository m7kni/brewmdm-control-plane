package layercompose

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

func layerOpaqueProfile(t *testing.T) []byte {
	t.Helper()
	raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.legacy", "PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Legacy profile", "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.loginwindow", "PayloadVersion": 1, "PayloadIdentifier": "com.example.login", "PayloadUUID": uuid.NewString(), "LoginwindowText": "Managed endpoint"}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestLayerAdoptionRefusalIsUnitScopedAndRetryable(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	session := layerSession(t, h, "admin")
	direct, document := uuid.New(), uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'com.example.legacy',false,'imperative','imperative_capability_unavailable',decode(repeat('0',64),'hex'),1,'absent')`, direct, e); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profile_documents(id,enrolment_id,assignment_id,profile_identifier,profile_uuid,payload_uuid) VALUES($1,$2,$3,'com.example.legacy',$4,$5)`, document, e, direct, uuid.New(), uuid.New()); err != nil {
		t.Fatal(err)
	}
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), v, nil)
	legacyRaw := layerOpaqueProfile(t)
	if _, err := v.ValidateForLayer(legacyRaw); err != nil {
		t.Fatalf("invalid fixture: %v", err)
	}
	if _, err := a.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "legacy", ProfileRaw: legacyRaw}, "adopt-legacy-identifier-key"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "privacy", ProfileRaw: q4Profile()}, "adopt-other-identifier-key"); err != nil {
		t.Fatal(err)
	}
	worker := NewWorker(h.ApplicationPool(), profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	layerPhysicalPrefixWait(t, h, e, func() error { return worker.EvaluateEnrolment(ctx, e) })
	var status string
	var rejected []byte
	var retry bool
	var other, legacy int
	err = h.ApplicationPool().QueryRow(ctx, `SELECT head.status,evaluation.unit_rejections,head.retry_after IS NOT NULL,(SELECT count(*) FROM mdm_layer_units WHERE enrolment_id=$1 AND compile_unit='pppc'),(SELECT count(*) FROM mdm_profile_assignments WHERE id=$2 AND owner='direct') FROM mdm_layer_device_state head JOIN mdm_layer_evaluations evaluation ON evaluation.id=head.accepted_evaluation_id WHERE head.enrolment_id=$1`, e, direct).Scan(&status, &rejected, &retry, &other, &legacy)
	if err != nil {
		t.Fatal(err)
	}
	var reasons []map[string]any
	if err := json.Unmarshal(rejected, &reasons); err != nil {
		t.Fatal(err)
	}
	if status != "selected" || !retry || len(reasons) != 1 || reasons[0]["reason"] != "adoption-refused" || reasons[0]["detail"] != "editor-document-bound" || other != 1 || legacy != 1 {
		t.Fatalf("unit rejection status=%s retry=%t reasons=%s other=%d legacy=%d", status, retry, rejected, other, legacy)
	}
	// A retry while still editor-bound cannot reapply the already accepted PPPC
	// unit, advance the accepted generation or append an identical evaluation.
	var evaluationsBefore int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_layer_evaluations WHERE enrolment_id=$1`, e).Scan(&evaluationsBefore); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_layer_device_state SET retry_after=clock_timestamp()-interval '1 second' WHERE enrolment_id=$1`, e); err != nil {
		t.Fatal(err)
	}
	// This real retry traverses unchangedRetryStillRejected and its SQL
	// savepoint probe under the already-held outer transaction prefix.
	layerPhysicalPrefixWait(t, h, e, func() error { return worker.Tick(ctx) })
	var generation, commands int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT head.accepted_generation,(SELECT count(*) FROM mdm_profile_command_ownership ownership JOIN mdm_profile_assignments assignment ON assignment.id=ownership.assignment_id WHERE assignment.enrolment_id=$1 AND assignment.profile_identifier='com.brewmdm.layer.pppc') FROM mdm_layer_device_state head WHERE head.enrolment_id=$1`, e).Scan(&generation, &commands); err != nil {
		t.Fatal(err)
	}
	if generation != 1 || commands != 1 {
		t.Fatalf("rejected-unit retry changed unrelated unit: generation=%d commands=%d", generation, commands)
	}
	var rejectionAudits int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.layer.unit-rejected' AND subject_id=$1`, e).Scan(&rejectionAudits); err != nil {
		t.Fatal(err)
	}
	if rejectionAudits != 1 {
		t.Fatalf("duplicate unit-rejected audit on identical retry: %d", rejectionAudits)
	}
	var evaluationsAfter int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_layer_evaluations WHERE enrolment_id=$1`, e).Scan(&evaluationsAfter); err != nil {
		t.Fatal(err)
	}
	if evaluationsAfter != evaluationsBefore {
		t.Fatalf("identical refused unit created unbounded evaluation: %d -> %d", evaluationsBefore, evaluationsAfter)
	}
	// An application-role writer must not rewrite a committed evaluation's
	// rejection evidence in another transaction, even for the granted column.
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_layer_evaluations SET unit_rejections='[]' WHERE id=(SELECT accepted_evaluation_id FROM mdm_layer_device_state WHERE enrolment_id=$1)`, e); err == nil {
		t.Fatal("application role rewrote committed evaluation rejection evidence")
	}
	// Clearing the historical blocker permits only that unit to adopt; the
	// selected generation stays 1 and its PPPC command remains unchanged.
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_profile_documents WHERE id=$1`, document); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_layer_device_state SET retry_after=clock_timestamp()-interval '1 second' WHERE enrolment_id=$1`, e); err != nil {
		t.Fatal(err)
	}
	layerPhysicalPrefixWait(t, h, e, func() error { return worker.Tick(ctx) })
	var owner string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT owner FROM mdm_profile_assignments WHERE id=$1`, direct).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	if owner != "layer" {
		t.Fatalf("cleared blocker not adopted: %s", owner)
	}
	var receiptEvaluation, latestEvaluation, acceptedEvaluation uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT receipt.layer_evaluation_id,head.latest_evaluation_id,head.accepted_evaluation_id FROM mdm_profile_assignments assignment JOIN mdm_profile_intent_receipts receipt ON receipt.id=assignment.authority_receipt_id JOIN mdm_layer_device_state head ON head.enrolment_id=assignment.enrolment_id WHERE assignment.id=$1`, direct).Scan(&receiptEvaluation, &latestEvaluation, &acceptedEvaluation); err != nil {
		t.Fatal(err)
	}
	if latestEvaluation == acceptedEvaluation || receiptEvaluation != acceptedEvaluation {
		t.Fatalf("adoption receipt must bind selected generation: receipt=%s latest=%s accepted=%s", receiptEvaluation, latestEvaluation, acceptedEvaluation)
	}
	// The newly adopted unit must survive the actual delayed-work authority
	// fence; an unchanged retry evaluation cannot authorise its generation.
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	approved, err := worker.profiles.LayerDelayedAuthorityTx(ctx, tx, layerTestScope(ctx, t, tx, e), e, direct)
	if err != nil {
		t.Fatal(err)
	}
	if !approved {
		t.Fatal("accepted adopted unit denied at delayed-delivery boundary")
	}
}
