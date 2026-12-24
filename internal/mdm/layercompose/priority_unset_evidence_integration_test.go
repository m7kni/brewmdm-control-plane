package layercompose

import (
	"context"
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func TestLayerUnsetGroupPriorityWithholdsUnrelatedPPPCRevocation(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	writer := layerSession(t, h, "admin")
	admin := layerSession(t, h, "admin")
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), v, nil)
	grant, err := a.Create(ctx, writer, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "PPPC", ProfileRaw: q4Profile()}, "unset-priority-grant")
	if err != nil {
		t.Fatal(err)
	}
	worker := NewWorker(h.ApplicationPool(), profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), nil)
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	group := layerGroup(t, h, admin)
	agent := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'priority-less','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, agent, admin.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, agent); err != nil {
		t.Fatal(err)
	}
	var channel string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	proof := sha256.Sum256([]byte("unset priority correlation"))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, agent, proof[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := a.SetGroupPriority(ctx, writer, group, 10, "unset-priority-temporary"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Create(ctx, writer, AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "priority-less blocker", AbsentKeys: []string{"opaque/profile/com.example.other"}}, "unset-priority-other"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.AdminPool().Exec(ctx, `DELETE FROM mdm_layer_group_priorities WHERE group_id=$1`, group); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Revise(ctx, writer, grant.AssignmentID, RevisionInput{State: "retracted"}, "unset-priority-retract"); err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var status string
	var generation int64
	var changes, causes []byte
	var present bool
	var citations int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT head.status,head.accepted_generation,ev.withheld_changes,ev.causing_revisions,unit.desired_present,(SELECT count(*) FROM mdm_layer_enrolment_citations WHERE enrolment_id=$1 AND cited_kind='group') FROM mdm_layer_device_state head JOIN mdm_layer_evaluations ev ON ev.id=head.latest_evaluation_id JOIN mdm_profile_assignments unit ON unit.enrolment_id=head.enrolment_id WHERE head.enrolment_id=$1`, e).Scan(&status, &generation, &changes, &causes, &present, &citations); err != nil {
		t.Fatal(err)
	}
	if status != "rejected-priority-unset" || generation != 1 || !present || !containsRevocation(changes) || string(causes) == "[]" || citations != 1 {
		t.Fatalf("unset status=%s generation=%d present=%t changes=%s causes=%s citations=%d", status, generation, present, changes, causes, citations)
	}
}
