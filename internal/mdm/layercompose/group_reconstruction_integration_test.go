package layercompose

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

// A real revision from the group service, rather than inserted memberships or
// a synthetic layer trigger, must reach the composer through citation expansion.
func TestLayerDynamicMembershipReconstructsConflictedGroupGrantAndRevocation(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	admin, writer := layerSession(t, h, "admin"), layerSession(t, h, "admin")
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	agent := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,update_ring,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'layer dynamic','test','active','canary',clock_timestamp(),$2,'macos','/opt/homebrew')`, agent, admin.UserID); err != nil {
		t.Fatal(err)
	}
	var channel string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	proof := sha256.Sum256([]byte("dynamic correlation"))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, agent, proof[:]); err != nil {
		t.Fatal(err)
	}
	groupService := groups.NewService(h.ApplicationPool(), groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})
	createGroup := func(name string, members []string) uuid.UUID {
		t.Helper()
		d := sha256.Sum256([]byte("create:" + name))
		f := sha256.Sum256([]byte("request:" + name))
		result, err := groupService.Create(ctx, groups.CreateInput{UserID: admin.UserID, SessionID: admin.ID, Name: name, EndpointIDs: members, IdempotencyDigest: d[:], RequestFingerprint: f[:]})
		if err != nil {
			t.Fatal(err)
		}
		return uuid.MustParse(result.Group.ID)
	}
	g1, g2, g3 := createGroup("Layer reconstruction G1", []string{agent.String()}), createGroup("Layer reconstruction G2", nil), createGroup("Layer reconstruction G3", []string{agent.String()})
	if err := groupService.SetRule(ctx, groups.SetRuleInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: g2.String(), Rule: groups.Rule{Predicate: &groups.Predicate{Fact: "ring", Op: "equals", Value: "canary"}}}); err != nil {
		t.Fatal(err)
	}
	if revision, changed, err := groupService.Evaluate(ctx, groups.EvaluateInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: g2.String(), TriggerKind: "on-demand"}); err != nil || !changed || revision.Revision != 2 || len(revision.EndpointIDs) != 1 {
		t.Fatalf("dynamic membership: %+v %t %v", revision, changed, err)
	}
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), v, nil)
	for _, g := range []uuid.UUID{g1, g2, g3} {
		if _, err := a.SetGroupPriority(ctx, writer, g, 10, "reconstruction-priority-"+g.String()); err != nil {
			t.Fatal(err)
		}
	}
	grant, err := a.Create(ctx, writer, AssignmentInput{SelectorKind: "group", GroupID: g1, DisplayName: "G1 PPPC", ProfileRaw: q4Profile()}, "reconstruction-g1-grant")
	if err != nil {
		t.Fatal(err)
	}
	store := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	worker := NewWorker(h.ApplicationPool(), store, nil)
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var accepted int64
	var state string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT accepted_generation,status FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&accepted, &state); err != nil || accepted != 1 || state != "selected" {
		t.Fatalf("G1 grant: %d %s %v", accepted, state, err)
	}
	queue := mdmcommand.NewPostgresQueue(h.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
	var identifier, profileUUID string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile_identifier,profile_uuid::text FROM mdm_profiles WHERE id=(SELECT profile_id FROM mdm_layer_units WHERE enrolment_id=$1)`, e).Scan(&identifier, &profileUUID); err != nil {
		t.Fatal(err)
	}
	install, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
	if err != nil || install.Command == nil || install.Command.RequestType != "InstallProfile" {
		t.Fatalf("G1 delivery %+v %v", install, err)
	}
	probe, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: install.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
	if err != nil || probe.Command == nil || probe.Command.RequestType != "ProfileList" {
		t.Fatalf("G1 observer %+v %v", probe, err)
	}
	present, _ := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": identifier, "PayloadUUID": profileUUID}}})
	if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: present}); err != nil {
		t.Fatal(err)
	}
	var effective string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT transition_state FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&effective); err != nil || effective != "effective" {
		t.Fatalf("G1 device grant: %s %v", effective, err)
	}
	key := "opaque/profile/com.example.reconstruction-k2"
	g2claim, err := a.Create(ctx, writer, AssignmentInput{SelectorKind: "group", GroupID: g2, DisplayName: "G2 tombstone", AbsentKeys: []string{key}}, "reconstruction-g2-claim")
	if err != nil {
		t.Fatal(err)
	}
	g3claim, err := a.Create(ctx, writer, AssignmentInput{SelectorKind: "group", GroupID: g3, DisplayName: "G3 tombstone", AbsentKeys: []string{key}}, "reconstruction-g3-claim")
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var citations int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT head.status,head.accepted_generation,(SELECT count(*) FROM mdm_layer_enrolment_citations WHERE enrolment_id=$1 AND cited_kind='group') FROM mdm_layer_device_state head WHERE head.enrolment_id=$1`, e).Scan(&state, &accepted, &citations); err != nil || state != "conflict" || accepted != 1 || citations != 3 {
		t.Fatalf("G2/G3 tie: %s %d citations=%d err=%v", state, accepted, citations, err)
	}
	if _, err := a.Revise(ctx, writer, grant.AssignmentID, RevisionInput{State: "retracted"}, "reconstruction-g1-retract"); err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var withheld []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT head.status,head.accepted_generation,ev.withheld_changes FROM mdm_layer_device_state head JOIN mdm_layer_evaluations ev ON ev.id=head.latest_evaluation_id WHERE head.enrolment_id=$1`, e).Scan(&state, &accepted, &withheld); err != nil {
		t.Fatal(err)
	}
	var changes []WithheldChange
	if err := json.Unmarshal(withheld, &changes); err != nil {
		t.Fatal(err)
	}
	if state != "conflict" || accepted != 1 || len(changes) != 1 || changes[0].Kind != "revocation" || changes[0].Key == "" || changes[0].WithheldSince.IsZero() {
		t.Fatalf("retained grant: %s %d %s", state, accepted, withheld)
	}
	firstSince := changes[0].WithheldSince
	beforeGauge, err := worker.snapshot(ctx)
	if err != nil || beforeGauge.OldestWithheldRevocationSeconds <= 0 || time.Since(firstSince) <= 0 {
		t.Fatalf("retained revocation age/gauge: %+v since=%s err=%v", beforeGauge, firstSince, err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT transition_state FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&effective); err != nil || effective != "effective" {
		t.Fatalf("withheld revocation delivered: %s %v", effective, err)
	}
	// A real dynamic evaluation writes revision 3 without D, and citation expansion
	// must dirty D even though D is no longer in the new membership.
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET update_ring='broad' WHERE id=$1`, agent); err != nil {
		t.Fatal(err)
	}
	if revision, changed, err := groupService.Evaluate(ctx, groups.EvaluateInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: g2.String(), TriggerKind: "on-demand"}); err != nil || !changed || revision.Revision != 3 || len(revision.EndpointIDs) != 0 {
		t.Fatalf("dynamic removal: %+v %t %v", revision, changed, err)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	var dirty, evaluated int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT dirty_seq,evaluated_seq FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&dirty, &evaluated); err != nil || dirty <= evaluated {
		t.Fatalf("former member not dirtied through citation: %d/%d %v", dirty, evaluated, err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var selected uuid.UUID
	var causes []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT head.status,head.accepted_generation,entry.source_assignment_id,ev.causing_revisions FROM mdm_layer_device_state head JOIN mdm_layer_evaluations ev ON ev.id=head.latest_evaluation_id JOIN mdm_layer_generation_entries entry ON entry.enrolment_id=head.enrolment_id AND entry.generation=head.accepted_generation AND entry.canonical_key=$2 WHERE head.enrolment_id=$1`, e, key).Scan(&state, &accepted, &selected, &causes); err != nil || state != "selected" || selected != g3claim.AssignmentID || accepted != 2 || !hasCause(causes, "membership") {
		t.Fatalf("G3 after dynamic revision: state=%s generation=%d source=%s want=%s causes=%s err=%v", state, accepted, selected, g3claim.AssignmentID, causes, err)
	}
	removal, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
	if err != nil || removal.Command == nil || removal.Command.RequestType != "RemoveProfile" {
		t.Fatalf("revocation release: %+v %v", removal, err)
	}
	witness, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: removal.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
	if err != nil || witness.Command == nil || witness.Command.RequestType != "ProfileList" {
		t.Fatalf("revocation witness: %+v %v", witness, err)
	}
	absent, _ := plist.Marshal(map[string]any{"ProfileList": []any{}})
	if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: witness.Command.UUID, Raw: absent}); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT transition_state FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&effective); err != nil || effective != "absent" {
		t.Fatalf("revocation device outcome: %s %v", effective, err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT withheld_changes FROM mdm_layer_evaluations WHERE enrolment_id=$1 AND generation=2`, e).Scan(&withheld); err != nil || string(withheld) != "[]" {
		t.Fatalf("resolved withheld changes: %s %v (prior since=%s age=%s)", withheld, err, firstSince, time.Since(firstSince))
	}
	afterGauge, err := worker.snapshot(ctx)
	if err != nil || afterGauge.OldestWithheldRevocationSeconds != 0 {
		t.Fatalf("resolved revocation gauge: %+v %v", afterGauge, err)
	}
	_ = g2claim
}

func TestLayerStaticG1G2G3CitationReconstruction(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	admin, operator := layerSession(t, h, "admin"), layerSession(t, h, "operator")
	agent := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'static member','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, agent, admin.UserID); err != nil {
		t.Fatal(err)
	}
	var channel string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	proof := sha256.Sum256([]byte("static correlation"))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, agent, proof[:]); err != nil {
		t.Fatal(err)
	}
	gs := groups.NewService(h.ApplicationPool(), groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})
	create := func(name string) uuid.UUID {
		t.Helper()
		d := sha256.Sum256([]byte(name))
		f := sha256.Sum256([]byte("fingerprint" + name))
		result, err := gs.Create(ctx, groups.CreateInput{UserID: admin.UserID, SessionID: admin.ID, Name: name, EndpointIDs: []string{agent.String()}, IdempotencyDigest: d[:], RequestFingerprint: f[:]})
		if err != nil {
			t.Fatal(err)
		}
		return uuid.MustParse(result.Group.ID)
	}
	reviseMembership := func(g uuid.UUID, members []string, key string) {
		t.Helper()
		d := sha256.Sum256([]byte(key))
		f := sha256.Sum256([]byte("fingerprint" + key))
		if _, err := gs.Revise(ctx, groups.ReviseInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: g.String(), Name: "static revised " + key, EndpointIDs: members, IdempotencyDigest: d[:], RequestFingerprint: f[:]}); err != nil {
			t.Fatal(err)
		}
	}
	g1, g2 := create("Static G1"), create("Static G2")
	a := NewAuthoring(h.ApplicationPool(), nil, nil)
	for _, g := range []uuid.UUID{g1, g2} {
		if _, err := a.SetGroupPriority(ctx, operator, g, 20, "static-priority-"+g.String()); err != nil {
			t.Fatal(err)
		}
	}
	key := "opaque/profile/com.example.static-tie"
	first, err := a.Create(ctx, operator, AssignmentInput{SelectorKind: "group", GroupID: g1, DisplayName: "G1", AbsentKeys: []string{key}}, "static-g1-claim-key")
	if err != nil {
		t.Fatal(err)
	}
	second, err := a.Create(ctx, operator, AssignmentInput{SelectorKind: "group", GroupID: g2, DisplayName: "G2", AbsentKeys: []string{key}}, "static-g2-claim-key")
	if err != nil {
		t.Fatal(err)
	}
	worker := NewWorker(h.ApplicationPool(), nil, nil)
	evaluate := func(wantStatus string, wantSelected uuid.UUID) {
		t.Helper()
		if err := worker.Expand(ctx); err != nil {
			t.Fatal(err)
		}
		var dirty, evaluated int64
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT dirty_seq,evaluated_seq FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&dirty, &evaluated); err != nil || dirty <= evaluated {
			t.Fatalf("change did not dirty D: dirty=%d evaluated=%d err=%v", dirty, evaluated, err)
		}
		if err := worker.EvaluateEnrolment(ctx, e); err != nil {
			t.Fatal(err)
		}
		var status string
		var generation int64
		var citations int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT status,accepted_generation,(SELECT count(*) FROM mdm_layer_enrolment_citations WHERE enrolment_id=$1 AND cited_kind='group') FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&status, &generation, &citations); err != nil || status != wantStatus {
			t.Fatalf("status=%s want=%s generation=%d citations=%d err=%v", status, wantStatus, generation, citations, err)
		}
		if wantStatus == "conflict" && citations < 2 {
			t.Fatalf("missing conflicting group citations: %d", citations)
		}
		if wantSelected != uuid.Nil {
			var selected uuid.UUID
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT source_assignment_id FROM mdm_layer_generation_entries WHERE enrolment_id=$1 AND generation=$2 AND canonical_key=$3`, e, generation, key).Scan(&selected); err != nil || selected != wantSelected {
				t.Fatalf("winner=%s want=%s err=%v", selected, wantSelected, err)
			}
		}
	}
	evaluate("conflict", uuid.Nil)
	reviseMembership(g2, nil, "g2-removed")
	evaluate("selected", first.AssignmentID)
	reviseMembership(g2, []string{agent.String()}, "g2-restored")
	evaluate("conflict", uuid.Nil)
	g3 := create("Static G3")
	if _, err := a.SetGroupPriority(ctx, operator, g3, 30, "static-priority-g3"); err != nil {
		t.Fatal(err)
	}
	third, err := a.Create(ctx, operator, AssignmentInput{SelectorKind: "group", GroupID: g3, DisplayName: "G3", AbsentKeys: []string{key}}, "static-g3-claim-key")
	if err != nil {
		t.Fatal(err)
	}
	evaluate("selected", third.AssignmentID)
	if _, err := a.Revise(ctx, operator, third.AssignmentID, RevisionInput{State: "retracted"}, "static-g3-retract-key"); err != nil {
		t.Fatal(err)
	}
	evaluate("conflict", uuid.Nil)
	if _, err := a.Revise(ctx, operator, first.AssignmentID, RevisionInput{State: "retracted"}, "static-g1-retract-key"); err != nil {
		t.Fatal(err)
	}
	evaluate("selected", second.AssignmentID)
}
