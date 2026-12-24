package layercompose

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

// The group service's immutable revision is the only membership write. No
// synthetic layer trigger is inserted: Expand must discover each new revision.
func TestLayerRealStaticAndDynamicMembershipGrantPPPCAfterClaimExists(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"static", "dynamic"} {
		t.Run(kind, func(t *testing.T) {
			h := layerHarness(t)
			ctx := context.Background()
			e := layerEnrolment(t, h)
			admin, writer := layerSession(t, h, "admin"), layerSession(t, h, "admin")
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
				t.Fatal(err)
			}
			agent := uuid.New()
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,update_ring,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'new member','test','active','canary',clock_timestamp(),$2,'macos','/opt/homebrew')`, agent, admin.UserID); err != nil {
				t.Fatal(err)
			}
			var channel string
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
				t.Fatal(err)
			}
			proof := sha256.Sum256([]byte("production membership " + kind))
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, agent, proof[:]); err != nil {
				t.Fatal(err)
			}
			gs := groups.NewService(h.ApplicationPool(), groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})
			digest := sha256.Sum256([]byte("new group " + kind))
			fingerprint := sha256.Sum256([]byte("new group request " + kind))
			created, err := gs.Create(ctx, groups.CreateInput{UserID: admin.UserID, SessionID: admin.ID, Name: "PPPC new member " + kind, IdempotencyDigest: digest[:], RequestFingerprint: fingerprint[:]})
			if err != nil {
				t.Fatal(err)
			}
			groupID := uuid.MustParse(created.Group.ID)
			v, err := profiles.NewValidator(1 << 20)
			if err != nil {
				t.Fatal(err)
			}
			a := NewAuthoring(h.ApplicationPool(), v, nil)
			if _, err := a.SetGroupPriority(ctx, writer, groupID, 20, "production-priority-"+kind); err != nil {
				t.Fatal(err)
			}
			claim, err := a.Create(ctx, writer, AssignmentInput{SelectorKind: "group", GroupID: groupID, DisplayName: "Grant PPPC", ProfileRaw: q4Profile()}, "production-pppc-claim-"+kind)
			if err != nil {
				t.Fatal(err)
			}
			delivery := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
			worker := NewWorker(h.ApplicationPool(), delivery, nil)
			if err := worker.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			var initial int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_layer_generation_entries WHERE enrolment_id=$1`, e).Scan(&initial); err != nil || initial != 0 {
				t.Fatalf("grant visible before membership: %d %v", initial, err)
			}
			if kind == "static" {
				d := sha256.Sum256([]byte("static join"))
				f := sha256.Sum256([]byte("static join request"))
				revised, err := gs.Revise(ctx, groups.ReviseInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: groupID.String(), Name: "PPPC joined", EndpointIDs: []string{agent.String()}, IdempotencyDigest: d[:], RequestFingerprint: f[:]})
				if err != nil || revised.Revision.Revision != 2 {
					t.Fatalf("static revision: %+v %v", revised, err)
				}
			} else {
				if err := gs.SetRule(ctx, groups.SetRuleInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: groupID.String(), Rule: groups.Rule{Predicate: &groups.Predicate{Fact: "ring", Op: "equals", Value: "canary"}}}); err != nil {
					t.Fatal(err)
				}
				revised, changed, err := gs.Evaluate(ctx, groups.EvaluateInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: groupID.String(), TriggerKind: "on-demand"})
				if err != nil || !changed || revised.Revision != 2 || len(revised.EndpointIDs) != 1 {
					t.Fatalf("dynamic revision: %+v changed=%t err=%v", revised, changed, err)
				}
			}
			if err := worker.Expand(ctx); err != nil {
				t.Fatal(err)
			}
			var dirty, evaluated int64
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT dirty_seq,evaluated_seq FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&dirty, &evaluated); err != nil || dirty <= evaluated {
				t.Fatalf("production membership failed to dirty: %d/%d %v", dirty, evaluated, err)
			}
			if err := worker.EvaluateEnrolment(ctx, e); err != nil {
				t.Fatal(err)
			}
			var status string
			var generation int64
			var source uuid.UUID
			var causes []byte
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT head.status,head.accepted_generation,entry.source_assignment_id,ev.causing_revisions FROM mdm_layer_device_state head JOIN mdm_layer_evaluations ev ON ev.id=head.latest_evaluation_id JOIN mdm_layer_generation_entries entry ON entry.enrolment_id=head.enrolment_id AND entry.generation=head.accepted_generation WHERE head.enrolment_id=$1 AND entry.canonical_key LIKE 'pppc/%'`, e).Scan(&status, &generation, &source, &causes); err != nil || status != "selected" || generation != 2 || source != claim.AssignmentID || !hasCause(causes, "membership") {
				t.Fatalf("membership PPPC grant: status=%s gen=%d source=%s causes=%s err=%v", status, generation, source, causes, err)
			}
			queue := mdmcommand.NewPostgresQueue(h.ApplicationPool(), delivery.ObserveCommandResult).WithProfilePollGuard(delivery.GuardQueuedCommands)
			install, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
			if err != nil || install.Command == nil || install.Command.RequestType != "InstallProfile" {
				t.Fatalf("membership device grant: %+v %v", install, err)
			}
			probe, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: install.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
			if err != nil || probe.Command == nil || probe.Command.RequestType != "ProfileList" {
				t.Fatalf("membership observer: %+v %v", probe, err)
			}
			var identifier, profileUUID string
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile_identifier,profile_uuid::text FROM mdm_profiles WHERE id=(SELECT profile_id FROM mdm_layer_units WHERE enrolment_id=$1)`, e).Scan(&identifier, &profileUUID); err != nil {
				t.Fatal(err)
			}
			present, _ := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": identifier, "PayloadUUID": profileUUID}}})
			if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: present}); err != nil {
				t.Fatal(err)
			}
			var effective string
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT transition_state FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&effective); err != nil || effective != "effective" {
				t.Fatalf("PPPC membership device effect: %s %v", effective, err)
			}

			edit := groups.AppRemovalsInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: groupID.String()}
			if kind == "dynamic" {
				edit.Rule = &groups.Rule{Predicate: &groups.Predicate{Fact: "platform", Op: "equals", Value: "ios"}}
			}
			checkProfilePreview(t, gs, edit, identifier)
			if kind == "static" {
				edit.EndpointIDs = []string{agent.String()}
			} else {
				edit.Rule = &groups.Rule{Predicate: &groups.Predicate{Fact: "platform", Op: "equals", Value: "macos"}}
			}
			checkProfilePreview(t, gs, edit, "")
		})
	}
}

func checkProfilePreview(t *testing.T, service *groups.Service, edit groups.AppRemovalsInput, identifier string) {
	t.Helper()
	preview, err := service.PreviewAppRemovals(t.Context(), edit, PreviewProfileRemovals)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(preview)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Profiles []struct {
			Identifier, Name string
			DeviceCount      int
		}
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if identifier == "" {
		if len(result.Profiles) != 0 {
			t.Fatalf("profile stays on the Mac, got %s", raw)
		}
		return
	}
	if len(result.Profiles) != 1 || result.Profiles[0].Identifier != identifier || result.Profiles[0].Name == "" || result.Profiles[0].DeviceCount != 1 {
		t.Fatalf("want one Mac losing %s, got %s", identifier, raw)
	}
}
