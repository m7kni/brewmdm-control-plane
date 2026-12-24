package layercompose

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func TestInteractiveOfferAndLayerComposition(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"unrelated-update", "automatic-direct", "layer-first-overlap", "group-overlap-projection"} {
		t.Run(scenario, func(t *testing.T) {
			h := layerHarness(t)
			ctx := t.Context()
			pool := h.ApplicationPool()
			enrolment, other := layerEnrolment(t, h), layerEnrolment(t, h)
			for _, e := range []uuid.UUID{enrolment, other} {
				for _, query := range []string{
					`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`,
					`UPDATE mdm_devices SET os_version='27.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`,
					`UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities='{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy","com.apple.configuration.legacy.interactive"],"assets":["com.apple.asset.data"]}}}'::jsonb WHERE id=$1`,
					`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`,
				} {
					if _, err := pool.Exec(ctx, query, e); err != nil {
						t.Fatal(err)
					}
				}
				layerCapabilityReport(ctx, t, h, e)
			}
			validator, err := profiles.NewValidator(1 << 20)
			if err != nil {
				t.Fatal(err)
			}
			session := layerSession(t, h, "admin")
			store := profiles.NewPostgresStore(pool, audit.NewPostgresAppender(), profiles.RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://profiles.example.test"})
			uploadStore := store
			if scenario == "automatic-direct" {
				uploadStore = profiles.NewPostgresStore(pool, audit.NewPostgresAppender())
			}
			service, err := profiles.NewService(uploadStore, validator)
			if err != nil {
				t.Fatal(err)
			}
			author := NewAuthoring(pool, validator, nil)
			worker := NewWorker(pool, store, nil)
			var offer profiles.Delivery
			if scenario == "automatic-direct" {
				// Use the real pre-layer writer, not the layer adapter, for this control.
				offer, err = service.Upload(ctx, session, enrolment.String(), layerOpaqueProfile(t), "upload-automatic-direct-login-window")
				if err != nil {
					t.Fatal(err)
				}
			} else {
				service.SetLayerAdapter(author)
			}
			compose := func() (string, int64) {
				t.Helper()
				if err := worker.Expand(ctx); err != nil {
					t.Fatal(err)
				}
				if err := worker.EvaluateEnrolment(ctx, enrolment); err != nil {
					t.Fatal(err)
				}
				var status string
				var generation int64
				if err := pool.QueryRow(ctx, `SELECT status,accepted_generation FROM mdm_layer_device_state WHERE enrolment_id=$1`, enrolment).Scan(&status, &generation); err != nil {
					t.Fatal(err)
				}
				return status, generation
			}
			assertOverlapShown := func(e uuid.UUID, assignment AssignmentRevision) {
				t.Helper()
				deliveries, err := service.ListForEnrolment(ctx, session, e.String())
				if err != nil {
					t.Fatal(err)
				}
				index := slices.IndexFunc(deliveries, func(d profiles.Delivery) bool {
					return d.LayerAssignmentID == assignment.AssignmentID.String() && d.LayerRevision == assignment.Revision
				})
				if index < 0 {
					t.Errorf("profile list omitted the rejected overlap revision: %+v", assignment)
					return
				}
				if row := deliveries[index]; row.State != "rejected" || row.RejectionReason != "interactive-profile-overlap" {
					t.Errorf("profile list state=%q reason=%q; want rejected interactive-profile-overlap", row.State, row.RejectionReason)
				}
			}
			if scenario == "group-overlap-projection" {
				if _, err := service.UploadInteractive(ctx, session, enrolment.String(), layerOpaqueProfile(t), "upload-group-target-interactive-offer", "Optional login window"); err != nil {
					t.Fatal(err)
				}
				group := layerGroup(t, h, layerSession(t, h, "admin"))
				if _, err := pool.Exec(ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2),($1,1,$3)`, group, enrolment, other); err != nil {
					t.Fatal(err)
				}
				if _, err := author.SetGroupPriority(ctx, session, group, 10, "group-overlap-priority"); err != nil {
					t.Fatal(err)
				}
				// A distinct identifier still addresses the same Login Window payload domain.
				overlap := []byte(strings.ReplaceAll(string(layerOpaqueProfile(t)), "com.example.legacy", "com.example.group-login"))
				claim, err := author.Create(ctx, session, AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "Managed group login window", ProfileRaw: overlap}, "create-overlapping-group-login-window")
				if err != nil {
					t.Fatal(err)
				}
				if status, generation := compose(); status != "rejected-compile-invalid" || generation != 0 {
					t.Fatalf("group overlap was not rejected before delivery: status=%s generation=%d", status, generation)
				}
				assertOverlapShown(enrolment, claim)
				members, err := author.ListMembers(ctx, session, claim.AssignmentID, "", 10)
				if err != nil || len(members.Items) != 2 {
					t.Fatalf("expected both group members: %+v, %v", members, err)
				}
				for _, member := range members.Items {
					switch member.EnrolmentID {
					case enrolment:
						if member.State != "rejected" || member.RejectionReason != "interactive-profile-overlap" || member.SelectedRoute != nil || member.UpdatedAt == nil {
							t.Errorf("member's overlap rejection is missing: %+v", member)
						}
					case other:
						if member.State != "evaluation_pending" || member.RejectionReason != "" {
							t.Errorf("rejection leaked to an unevaluated member: %+v", member)
						}
					default:
						t.Errorf("unexpected group member: %+v", member)
					}
				}
				otherDeliveries, err := service.ListForEnrolment(ctx, session, other.String())
				if err != nil || slices.ContainsFunc(otherDeliveries, func(d profiles.Delivery) bool { return d.LayerAssignmentID == claim.AssignmentID.String() }) {
					t.Fatalf("device profile list leaked the other member's rejection: %v, %v", otherDeliveries, err)
				}
				return
			}
			assignment, err := author.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Privacy settings", ProfileRaw: q4Profile()}, "create-layered-privacy-settings")
			if err != nil {
				t.Fatal(err)
			}
			status, generation := compose()
			if scenario == "automatic-direct" {
				var retained bool
				if err := pool.QueryRow(ctx, `SELECT a.owner='direct' AND a.presentation='automatic' AND a.desired_present AND a.desired_route='imperative'
AND NOT EXISTS(SELECT 1 FROM mdm_layer_units WHERE enrolment_id=$2) FROM mdm_profile_assignments a WHERE a.id=$1`, offer.AssignmentID, enrolment).Scan(&retained); err != nil {
					t.Fatal(err)
				}
				if status != "legacy-direct-present" || generation != 0 || !retained {
					t.Fatalf("automatic direct did not exclude composition: status=%s generation=%d retained=%t", status, generation, retained)
				}
				return
			}
			if status != "selected" || generation != 1 {
				t.Fatalf("unrelated privacy layer not accepted: status=%s generation=%d", status, generation)
			}
			if scenario == "layer-first-overlap" {
				// The source identifiers differ, but both profiles would claim PPPC.
				if _, err := service.UploadInteractive(ctx, session, enrolment.String(), q4Profile(), "offer-overlapping-privacy-settings", "Optional privacy settings"); !errors.Is(err, profiles.ErrConflict) {
					t.Fatalf("overlapping offer against published privacy layer: %v", err)
				}
				return
			}
			offer, err = service.UploadInteractive(ctx, session, enrolment.String(), layerOpaqueProfile(t), "upload-interactive-login-window", "Optional login window")
			if err != nil {
				t.Fatal(err)
			}
			updated := []byte(strings.NewReplacer("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "cccccccc-cccc-4ccc-8ccc-cccccccccccc", ">Allow<", ">Deny<").Replace(string(q4Profile())))
			if _, err := author.Revise(ctx, session, assignment.AssignmentID, RevisionInput{State: "claim", ProfileRaw: updated}, "revise-layered-privacy-settings"); err != nil {
				t.Fatal(err)
			}
			if status, generation = compose(); status != "selected" || generation != 2 {
				t.Fatalf("unrelated privacy update not accepted: status=%s generation=%d", status, generation)
			}

			var offerKey, layerKey string
			var consent, layerAuthority, noNative, isolated bool
			if err := pool.QueryRow(ctx, `SELECT offer.identifier, layer.identifier,
 a.owner='direct' AND a.presentation='interactive' AND a.generation=$4 AND a.effective_profile_id IS NULL AND a.effective_route IS NULL
 AND own.presentation='interactive' AND own.visible_name='Optional login window' AND own.actor_user_id=$3 AND own.layer_evaluation_id IS NULL
 AND offer.declaration_type='com.apple.configuration.legacy.interactive'
 AND EXISTS(SELECT 1 FROM mdm_profile_route_audit audit WHERE audit.assignment_id=a.id AND audit.generation=a.generation
 AND audit.event_type='mdm.profile.intent-saved' AND audit.actor_user_id=$3),
 la.owner='layer' AND lreceipt.layer_evaluation_id=head.accepted_evaluation_id AND lreceipt.authority='layer_composition'
 AND position('<string>Deny</string>' IN convert_from(material.raw_profile,'UTF8'))>0 AND layer.declaration_type='com.apple.configuration.legacy',
 NOT EXISTS(SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands cmd ON cmd.id=q.command_id WHERE q.enrolment_id=$1 AND cmd.request_type IN ('InstallProfile','RemoveProfile')),
 NOT EXISTS(SELECT 1 FROM mdm_declaration_assignments assigned WHERE assigned.enrolment_id=$5)
FROM mdm_profile_assignments a JOIN mdm_profile_intent_receipts own ON own.id=a.authority_receipt_id
JOIN mdm_declarations offer ON offer.id=a.profile_declaration_id
JOIN mdm_layer_units unit ON unit.enrolment_id=a.enrolment_id AND unit.compile_unit='pppc'
JOIN mdm_profile_assignments la ON la.id=unit.profile_assignment_id
JOIN mdm_profiles material ON material.id=la.desired_profile_id
JOIN mdm_declarations layer ON layer.id=la.profile_declaration_id
JOIN mdm_profile_intent_receipts lreceipt ON lreceipt.id=la.authority_receipt_id
JOIN mdm_layer_device_state head ON head.enrolment_id=a.enrolment_id
WHERE a.id=$2 AND a.enrolment_id=$1`, enrolment, offer.AssignmentID, session.UserID, offer.Generation, other).Scan(&offerKey, &layerKey, &consent, &layerAuthority, &noNative, &isolated); err != nil {
				t.Fatal(err)
			}
			if !consent || !layerAuthority || !noNative || !isolated {
				t.Fatalf("consent=%t layer authority=%t no native mutation=%t device isolation=%t", consent, layerAuthority, noNative, isolated)
			}
			var channel string
			if err := pool.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
				t.Fatal(err)
			}
			engine := declarative.NewPostgresEngine(pool, false)
			request := declarative.Request{EnrolmentID: enrolment, Channel: mdm.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: "declaration-items"}
			assertChains := func(identifiers ...string) {
				t.Helper()
				served, err := engine.Serve(ctx, request)
				var manifest declarative.Manifest
				if err != nil || json.Unmarshal(served.Body, &manifest) != nil {
					t.Fatalf("read manifest: %s, %v", served.Body, err)
				}
				if len(manifest.Declarations.Configurations) != len(identifiers) || len(manifest.Declarations.Activations) != len(identifiers) || len(manifest.Declarations.Assets) != len(identifiers) {
					t.Fatalf("unexpected served chains: %s", served.Body)
				}
				contains := func(items []declarative.Item, identifier string) bool {
					return slices.ContainsFunc(items, func(item declarative.Item) bool { return item.Identifier == identifier && item.ServerToken != "" })
				}
				for _, identifier := range identifiers {
					if !contains(manifest.Declarations.Configurations, identifier) || !contains(manifest.Declarations.Activations, identifier+".activation") || !contains(manifest.Declarations.Assets, identifier+".asset") {
						t.Fatalf("incomplete served chain %q: %s", identifier, served.Body)
					}
				}
			}
			assertChains(offerKey, layerKey)

			// Different profile identities do not make two Login Window payloads
			// disjoint. The candidate must retain the accepted privacy generation.
			overlap := []byte(strings.NewReplacer("com.example.legacy", "com.example.layer-login", "com.example.login", "com.example.layer-login.payload").Replace(string(layerOpaqueProfile(t))))
			overlapClaim, err := author.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Managed login window", ProfileRaw: overlap}, "create-overlapping-login-window")
			if err != nil {
				t.Fatal(err)
			}
			if status, generation = compose(); status != "rejected-compile-invalid" || generation != 2 {
				t.Fatalf("overlapping layer did not retain accepted generation: status=%s generation=%d", status, generation)
			}
			assertOverlapShown(enrolment, overlapClaim)
			assertChains(offerKey, layerKey)

			queue := mdmcommand.NewPostgresQueue(pool, store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
			poll := func(result mdmcommand.Result) mdmcommand.Reply {
				t.Helper()
				reply, err := queue.ReportAndNext(ctx, enrolment, result)
				if err != nil {
					t.Fatal(err)
				}
				return reply
			}
			ack := func(command, raw string) mdmcommand.Reply {
				t.Helper()
				return poll(mdmcommand.Result{Status: "Acknowledged", CommandUUID: command, Raw: []byte(raw)})
			}
			const emptyReply = `<plist version="1.0"><dict/></plist>`
			const absent = `<plist version="1.0"><dict><key>ProfileList</key><array/></dict></plist>`
			next := poll(mdmcommand.Result{Status: "Idle"})
			for drained := 0; next.Command != nil; drained++ {
				if drained >= 8 || next.Command.RequestType != "DeclarativeManagement" {
					t.Fatalf("unexpected pre-withdrawal queue: %#v", next.Command)
				}
				next = ack(next.Command.UUID, emptyReply)
			}
			removal, err := service.Remove(ctx, session, enrolment.String(), offer.ProfileIdentifier, "withdraw-coexisting-login-window")
			if err != nil {
				t.Fatal(err)
			}
			pre := poll(mdmcommand.Result{Status: "Idle"})
			if pre.Command == nil || pre.Command.RequestType != "ProfileList" || pre.Command.UUID != removal.CommandUUID {
				t.Fatalf("expected offer's pre-withdrawal observation: %#v", pre.Command)
			}
			sync := ack(pre.Command.UUID, absent)
			if sync.Command == nil || sync.Command.RequestType != "DeclarativeManagement" {
				t.Fatalf("expected exact manifest sync: %#v", sync.Command)
			}
			assertChains(layerKey)
			post := ack(sync.Command.UUID, emptyReply)
			if post.Command == nil || post.Command.RequestType != "ProfileList" || post.Command.UUID == pre.Command.UUID {
				t.Fatalf("expected new post-manifest observation: %#v", post.Command)
			}
			if status, generation = compose(); status != "rejected-compile-invalid" || generation != 2 {
				t.Fatalf("manifest withdrawal is not terminal absence: status=%s generation=%d", status, generation)
			}
			if final := ack(post.Command.UUID, absent); final.Command != nil {
				t.Fatalf("withdrawal emitted another command: %#v", final.Command)
			}
			var terminal bool
			if err := pool.QueryRow(ctx, `SELECT NOT desired_present AND effective_profile_id IS NULL AND profile_declaration_id IS NULL AND transition_state='absent' AND generation=$2
AND EXISTS(SELECT 1 FROM mdm_profile_route_audit audit WHERE audit.assignment_id=a.id AND audit.generation=a.generation
 AND audit.event_type='mdm.profile.declarative-removal')
FROM mdm_profile_assignments a WHERE a.id=$1`, offer.AssignmentID, offer.Generation+1).Scan(&terminal); err != nil || !terminal {
				t.Fatalf("offer did not reach terminal absence: %t, %v", terminal, err)
			}
			assertChains(layerKey)
			if status, generation = compose(); status != "selected" || generation != 3 {
				t.Fatalf("fresh absence did not release the blocked layer: status=%s generation=%d", status, generation)
			}
		})
	}
}
