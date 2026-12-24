package layercompose

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
)

func TestLayerGroupPriorityExpansionAndCorrelationCarry(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	admin := layerSession(t, h, "admin")
	operator := layerSession(t, h, "operator")
	agent := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'agent','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, agent, admin.UserID); err != nil {
		t.Fatal(err)
	}
	channel := ""
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	proof := sha256.Sum256([]byte("layer correlation"))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, agent, proof[:]); err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), nil, nil)
	second := uuid.New()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Layer alternate',0,$2,clock_timestamp(),clock_timestamp())`, second, admin.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Layer alternate',$2,$3,clock_timestamp())`, second, proof[:], admin.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=1 WHERE id=$1`, second); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	groups := []uuid.UUID{layerGroup(t, h, admin), second}
	for i, group := range groups {
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, agent); err != nil {
			t.Fatal(err)
		}
		if _, err := a.SetGroupPriority(ctx, operator, group, 10+i*10, "group-priority-"+group.String()); err != nil {
			t.Fatal(err)
		}
	}
	key := "opaque/profile/com.example.group-policy"
	var ids []uuid.UUID
	for _, group := range groups {
		result, err := a.Create(ctx, operator, AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "group policy", AbsentKeys: []string{key}}, "group-claim-"+group.String())
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, result.AssignmentID)
	}
	worker := NewWorker(h.ApplicationPool(), nil, nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var selected uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT source_assignment_id FROM mdm_layer_generation_entries WHERE enrolment_id=$1 AND generation=1 AND canonical_key=$2`, e, key).Scan(&selected); err != nil {
		t.Fatal(err)
	}
	if selected != ids[1] {
		t.Fatalf("higher-priority group lost: %s", selected)
	}
	tie, err := a.Create(ctx, operator, AssignmentInput{SelectorKind: "group", GroupID: groups[1], DisplayName: "tied group", AbsentKeys: []string{key}}, "group-tie-assignment-key")
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var status string
	var currentGeneration int64
	var citedAssignments int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT head.status,head.accepted_generation,(SELECT count(*) FROM mdm_layer_enrolment_citations WHERE enrolment_id=$1 AND cited_kind='assignment') FROM mdm_layer_device_state head WHERE head.enrolment_id=$1`, e).Scan(&status, &currentGeneration, &citedAssignments); err != nil {
		t.Fatal(err)
	}
	if status != "conflict" || currentGeneration != 1 || citedAssignments != 3 {
		t.Fatalf("tie not withheld/cited: status=%s generation=%d assignments=%d", status, currentGeneration, citedAssignments)
	}
	if _, err := a.Revise(ctx, operator, tie.AssignmentID, RevisionInput{State: "retracted"}, "group-tie-retract-key"); err != nil {
		t.Fatal(err)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT status,accepted_generation FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&status, &currentGeneration); err != nil {
		t.Fatal(err)
	}
	if status != "unchanged" || currentGeneration != 1 {
		t.Fatalf("tie did not clear: status=%s generation=%d", status, currentGeneration)
	}
	if _, err := a.SetGroupPriority(ctx, operator, groups[0], 30, "group-priority-bump"); err != nil {
		t.Fatal(err)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT source_assignment_id FROM mdm_layer_generation_entries WHERE enrolment_id=$1 AND generation=2 AND canonical_key=$2`, e, key).Scan(&selected); err != nil {
		t.Fatal(err)
	}
	if selected != ids[0] {
		t.Fatalf("priority change did not recompose: %s", selected)
	}
	var causes []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT causing_revisions FROM mdm_layer_evaluations WHERE enrolment_id=$1 AND generation=2`, e).Scan(&causes); err != nil {
		t.Fatal(err)
	}
	if !hasCause(causes, "priority") {
		t.Fatalf("priority cause missing from attribution: %s", causes)
	}
	var auditData []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT data FROM audit_events WHERE event_type='mdm.profile.layer-composed' AND subject_id=$1 AND data->>'generation'='2'`, e).Scan(&auditData); err != nil {
		t.Fatal(err)
	}
	var composed map[string]any
	if err := json.Unmarshal(auditData, &composed); err != nil {
		t.Fatal(err)
	}
	if composed["schemaVersion"] != float64(1) || composed["causesDigest"] == nil || composed["causesTruncated"] != false || composed["evaluationId"] == nil {
		t.Fatalf("composition audit missing closed attribution fields: %s", auditData)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_agent_device_correlations SET status='uncorrelated',confidence='none',agent_device_id=NULL WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var targeting string
	var generation int64
	var citations int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT head.targeting,head.accepted_generation,(SELECT count(*) FROM mdm_layer_enrolment_citations WHERE enrolment_id=$1 AND cited_kind='group') FROM mdm_layer_device_state head WHERE enrolment_id=$1`, e).Scan(&targeting, &generation, &citations); err != nil {
		t.Fatal(err)
	}
	if targeting != "carried-forward" || generation != 2 || citations != 2 {
		t.Fatalf("correlation loss targeting=%s generation=%d citations=%d", targeting, generation, citations)
	}
	var carryWithheld []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT evaluation.withheld_changes FROM mdm_layer_device_state head JOIN mdm_layer_evaluations evaluation ON evaluation.id=head.latest_evaluation_id WHERE head.enrolment_id=$1`, e).Scan(&carryWithheld); err != nil {
		t.Fatal(err)
	}
	if !hasWithheldKind(carryWithheld, "membership-unverified") {
		t.Fatalf("carried membership risk not recorded: %s", carryWithheld)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT evaluation.causing_revisions FROM mdm_layer_device_state head JOIN mdm_layer_evaluations evaluation ON evaluation.id=head.latest_evaluation_id WHERE head.enrolment_id=$1`, e).Scan(&causes); err != nil {
		t.Fatal(err)
	}
	if !hasCause(causes, "carried-forward") || !hasCause(causes, "correlation") {
		t.Fatalf("carry attribution incomplete: %s", causes)
	}
	// Priority can be unset while correlation is lost. The rejected
	// carried evaluation must still commit citations and retained-grant risk.
	if _, err := h.AdminPool().Exec(ctx, `DELETE FROM mdm_layer_group_priorities WHERE group_id=$1`, groups[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,group_id) VALUES('group_priority',$1)`, groups[0]); err != nil {
		t.Fatal(err)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatalf("carried priority bypassed epilogue: %v", err)
	}
	var rejected, risk []byte
	var rejectedStatus string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT ev.status,ev.causing_revisions,ev.withheld_changes FROM mdm_layer_device_state head JOIN mdm_layer_evaluations ev ON ev.id=head.latest_evaluation_id WHERE head.enrolment_id=$1`, e).Scan(&rejectedStatus, &rejected, &risk); err != nil {
		t.Fatal(err)
	}
	if rejectedStatus != "rejected-priority-unset" || !hasCause(rejected, "priority") || !hasWithheldKind(risk, "membership-unverified") {
		t.Fatalf("carried priority rejection status=%s causes=%s withheld=%s", rejectedStatus, rejected, risk)
	}
	var cited int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_layer_enrolment_citations WHERE enrolment_id=$1 AND cited_kind='group'`, e).Scan(&cited); err != nil || cited != 2 {
		t.Fatalf("carried citations=%d err=%v", cited, err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_agent_device_correlations SET status='verified',confidence='verified',agent_device_id=$2 WHERE device_channel_id=$1`, channel, agent); err != nil {
		t.Fatal(err)
	}
	// The accepted citations must dirty the device even after the prior group
	// membership disappears from the new revision.
	for _, group := range groups {
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision) VALUES($1,2,'without endpoint',$2,$3,clock_timestamp(),1)`, group, proof[:], admin.UserID); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SELECT end_device_group_memberships($1,2,NULL,NULL)`, group); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=2 WHERE id=$1`, group); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT targeting,accepted_generation FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&targeting, &generation); err != nil {
		t.Fatal(err)
	}
	if targeting != "live" || generation != 3 {
		t.Fatalf("membership removal not composed: targeting=%s generation=%d", targeting, generation)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT causing_revisions FROM mdm_layer_evaluations WHERE enrolment_id=$1 AND generation=3`, e).Scan(&causes); err != nil {
		t.Fatal(err)
	}
	if !hasCause(causes, "membership") {
		t.Fatalf("membership cause missing: %s", causes)
	}
}

func hasWithheldKind(raw []byte, kind string) bool {
	var changes []WithheldChange
	if json.Unmarshal(raw, &changes) != nil {
		return false
	}
	for _, item := range changes {
		if item.Kind == kind {
			return true
		}
	}
	return false
}

func hasCause(raw []byte, kind string) bool {
	var causes []map[string]any
	if json.Unmarshal(raw, &causes) != nil {
		return false
	}
	for _, cause := range causes {
		if cause["kind"] == kind {
			return true
		}
	}
	return false
}
