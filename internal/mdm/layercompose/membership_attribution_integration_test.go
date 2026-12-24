package layercompose

import (
	"context"
	"crypto/sha256"
	"testing"

	"github.com/google/uuid"
)

func TestLayerMembershipAdditionAttributesOldClaimAndCitesGroup(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	admin := layerSession(t, h, "admin")
	operator := layerSession(t, h, "operator")
	group := layerGroup(t, h, admin)
	agent := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'new member','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, agent, admin.UserID); err != nil {
		t.Fatal(err)
	}
	var channel string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	proof := sha256.Sum256([]byte("membership added"))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, agent, proof[:]); err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), nil, nil)
	if _, err := a.SetGroupPriority(ctx, operator, group, 12, "membership-priority"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Create(ctx, operator, AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "Preexisting grant", AbsentKeys: []string{"opaque/profile/com.example.group-old"}}, "membership-old-claim"); err != nil {
		t.Fatal(err)
	}
	worker := NewWorker(h.ApplicationPool(), nil, nil)
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var prior int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT accepted_generation FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&prior); err != nil || prior != 1 {
		t.Fatalf("prior generation=%d err=%v", prior, err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, agent); err != nil {
		t.Fatal(err)
	}
	// Membership triggers the same dirty path as a group revision.
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,group_id) VALUES('group_priority',$1)`, group); err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var causes []byte
	var citation int
	var audit int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT ev.causing_revisions,(SELECT count(*) FROM mdm_layer_enrolment_citations WHERE enrolment_id=$1 AND cited_kind='group' AND cited_id=$2),(SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='mdm.profile.layer-composed') FROM mdm_layer_device_state head JOIN mdm_layer_evaluations ev ON ev.id=head.latest_evaluation_id WHERE head.enrolment_id=$1`, e, group).Scan(&causes, &citation, &audit); err != nil {
		t.Fatal(err)
	}
	if !hasCause(causes, "membership") || hasCause(causes, "authoring") || citation == 0 || audit < 2 {
		t.Fatalf("membership cause=%s citation=%d audit=%d", causes, citation, audit)
	}
	other := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'second member','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, other, admin.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, other); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_agent_device_correlations SET agent_device_id=$2 WHERE device_channel_id=$1`, channel, other); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id) VALUES('correlation_resolution',$1)`, e); err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT ev.causing_revisions FROM mdm_layer_device_state head JOIN mdm_layer_evaluations ev ON ev.id=head.latest_evaluation_id WHERE head.enrolment_id=$1`, e).Scan(&causes); err != nil {
		t.Fatal(err)
	}
	if !hasCause(causes, "correlation") {
		t.Fatalf("live agent switch without correlation attribution: %s", causes)
	}
}
