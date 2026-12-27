package layercompose

import (
	"bytes"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

func TestCommandOwnedPPPCUpdate(t *testing.T) {
	for _, tc := range []struct {
		name            string
		stuck, inFlight bool
		outcome         string
	}{
		{name: "already stuck", stuck: true},
		{name: "new change"},
		{name: "in flight", stuck: true, inFlight: true},
		{name: "in flight absent", stuck: true, inFlight: true, outcome: "absent"},
		{name: "in flight wrong source", stuck: true, inFlight: true, outcome: "DDM"},
		{name: "in flight removal", stuck: true, inFlight: true, outcome: "remove"},
		{name: "install in flight", inFlight: true},
		{name: "install in flight absent", inFlight: true, outcome: "absent"},
		{name: "install in flight wrong source", inFlight: true, outcome: "DDM"},
		{name: "install in flight removal", inFlight: true, outcome: "remove"},
	} {
		stuck, inFlight := tc.stuck, tc.inFlight
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			h := layerHarness(t)
			pool := h.ApplicationPool()
			e := layerEnrolment(t, h)
			if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
				t.Fatal(err)
			}
			v, err := profiles.NewValidator(1 << 20)
			if err != nil {
				t.Fatal(err)
			}
			session := layerSession(t, h, "admin")
			author := NewAuthoring(pool, v, nil)
			store := profiles.NewPostgresStore(pool, audit.NewPostgresAppender(), profiles.RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
			worker := NewWorker(pool, store, nil)
			add := func(raw []byte, key string) uuid.UUID {
				t.Helper()
				created, err := author.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: key, ProfileRaw: raw}, key)
				if err != nil {
					t.Fatal(err)
				}
				if err := worker.Tick(ctx); err != nil {
					t.Fatal(err)
				}
				return created.AssignmentID
			}
			retract := func(id uuid.UUID, key string) {
				t.Helper()
				if _, err := author.Revise(ctx, session, id, RevisionInput{State: "retracted"}, key); err != nil {
					t.Fatal(err)
				}
			}
			first := add(q4Profile(), "command-owned-first")
			var old uuid.UUID
			if err := pool.QueryRow(ctx, `SELECT desired_profile_id FROM mdm_profile_assignments WHERE enrolment_id=$1 AND desired_route='imperative' AND profile_identifier=$2`, e, profiles.LayerPPPCProfileIdentifier).Scan(&old); err != nil {
				t.Fatal(err)
			}
			// Restore the historical command effect either before composing the edit,
			// or after creating the pending declaration to reproduce an older server.
			restore := func() {
				t.Helper()
				if _, err := pool.Exec(ctx, `UPDATE mdm_profile_assignments SET effective_route='imperative',effective_profile_id=$2 WHERE enrolment_id=$1`, e, old); err != nil {
					t.Fatal(err)
				}
			}
			if !stuck {
				restore()
			}
			if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, e, []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`)); err != nil {
				t.Fatal(err)
			}
			layerCapabilityReport(ctx, t, h, e)
			if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, e); err != nil {
				t.Fatal(err)
			}
			second := add(secondPPPCProfile(string(q4Profile()), "Calendar"), "command-owned-second")
			queue := mdmcommand.NewPostgresQueue(pool, store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
			poll := mdmcommand.Result{Status: "Idle"}
			if stuck {
				var pending bool
				if err := pool.QueryRow(ctx, `SELECT transition_state='declarative_apply_pending' AND profile_declaration_id IS NOT NULL FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&pending); err != nil || !pending {
					t.Fatalf("expected legacy stuck assignment: %v", err)
				}
				if inFlight {
					served, err := queue.ReportAndNext(ctx, e, poll)
					if err != nil || served.Command == nil || served.Command.RequestType != "DeclarativeManagement" {
						t.Fatalf("serve pending declaration: %v", err)
					}
					poll = mdmcommand.Result{Status: "Acknowledged", CommandUUID: served.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}
				}
				restore()
				if err := store.Reconcile(ctx); err != nil {
					t.Fatal(err)
				}
				if err := worker.Tick(ctx); err != nil {
					t.Fatal(err)
				}
			} else if inFlight {
				// A third revision supersedes the command before the Mac reports
				// the failed second install. The first profile is still installed.
				served, err := queue.ReportAndNext(ctx, e, poll)
				if err != nil || served.Command == nil || served.Command.RequestType != "InstallProfile" {
					t.Fatalf("serve pending install: %v", err)
				}
				poll = mdmcommand.Result{Status: "Error", CommandUUID: served.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}
				retract(first, "command-owned-retract-first")
				if err := worker.Tick(ctx); err != nil {
					t.Fatal(err)
				}
			}
			var route, state string
			var clean bool
			var raw []byte
			var profileUUID string
			if err := pool.QueryRow(ctx, `SELECT a.desired_route,a.transition_state,p.raw_profile,p.profile_uuid::text,
    a.effective_profile_id=$2 AND a.desired_profile_id<>$2 AND a.profile_declaration_id IS NULL
    AND a.route_reason='imperative_command_owned'
    AND EXISTS(SELECT 1 FROM mdm_enrolment_validation_target WHERE enrolment_id=$1 AND platform='macos' AND model_family='Mac')
    AND NOT EXISTS(SELECT 1 FROM mdm_declaration_assignments da JOIN mdm_declarations d ON d.id=da.declaration_id WHERE da.enrolment_id=$1 AND d.origin='profile_route')
    AND NOT EXISTS(SELECT 1 FROM mdm_profile_route_actions WHERE assignment_id=a.id AND action='remove')
    FROM mdm_profile_assignments a JOIN mdm_profiles p ON p.id=a.desired_profile_id WHERE a.enrolment_id=$1`, e, old).Scan(&route, &state, &raw, &profileUUID, &clean); err != nil {
				t.Fatal(err)
			}
			if route != "imperative" || state != "imperative_install_pending" || !clean {
				t.Fatalf("command-owned update: route=%s state=%s clean=%t", route, state, clean)
			}
			if err := store.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			var triggers int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_layer_triggers WHERE enrolment_id=$1 AND kind='route'`, e).Scan(&triggers); err != nil || triggers != 0 {
				t.Fatalf("route churn: %d %v", triggers, err)
			}
			stable := func() {
				t.Helper()
				var generation int64
				if err := pool.QueryRow(ctx, `SELECT generation FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&generation); err != nil {
					t.Fatal(err)
				}
				if err := store.Reconcile(ctx); err != nil {
					t.Fatal(err)
				}
				if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_layer_triggers WHERE enrolment_id=$1 AND kind='route'`, e).Scan(&triggers); err != nil || triggers != 0 {
					t.Fatalf("repeated route trigger: %d %v", triggers, err)
				}
				// Even an unrelated evaluation must not reissue the settled route.
				if _, err := pool.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id) VALUES('route',$1)`, e); err != nil {
					t.Fatal(err)
				}
				if err := worker.Tick(ctx); err != nil {
					t.Fatal(err)
				}
				var current int64
				if err := pool.QueryRow(ctx, `SELECT generation FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&current); err != nil || current != generation {
					t.Fatalf("generation churn: %d to %d %v", generation, current, err)
				}
			}
			if tc.outcome == "remove" {
				if stuck {
					retract(first, "command-owned-retract-first")
				}
				retract(second, "command-owned-retract-second")
				if err := worker.Tick(ctx); err != nil {
					t.Fatal(err)
				}
			}
			next, err := queue.ReportAndNext(ctx, e, poll)
			if inFlight {
				if poll.Status == "Error" {
					if err != nil || next.Command != nil {
						t.Fatalf("failed install bypassed observation: %v %v", next.Command, err)
					}
					if err := store.Reconcile(ctx); err != nil {
						t.Fatal(err)
					}
					next, err = queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
				}
				if err == nil && next.Command != nil && next.Command.RequestType == "DeclarativeManagement" {
					next, err = queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
				}
				if err != nil || next.Command == nil || next.Command.RequestType != "ProfileList" {
					t.Fatalf("expected predecessor observation: %v", err)
				}
				var previousUUID string
				if err := pool.QueryRow(ctx, `SELECT profile_uuid::text FROM mdm_profiles WHERE id=$1`, old).Scan(&previousUUID); err != nil {
					t.Fatal(err)
				}
				items := []any{}
				if tc.outcome != "absent" {
					item := map[string]any{"PayloadIdentifier": profiles.LayerPPPCProfileIdentifier, "PayloadUUID": previousUUID}
					if tc.outcome == "DDM" {
						item["Source"] = "Declarative Device Management"
					}
					items = append(items, item)
				}
				observation, err := plist.Marshal(map[string]any{"ProfileList": items})
				if err != nil {
					t.Fatal(err)
				}
				next, err = queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: observation})
				if err != nil {
					t.Fatal(err)
				}
				var held, absent, released bool
				if err := pool.QueryRow(ctx, `SELECT effective_profile_id IS NOT DISTINCT FROM $2 AND effective_route='imperative', effective_profile_id IS NULL AND effective_route IS NULL, blocking_predecessor_queue_id IS NULL FROM mdm_profile_assignments WHERE enrolment_id=$1`, e, old).Scan(&held, &absent, &released); err != nil {
					t.Fatal(err)
				}
				if !released {
					t.Fatal("predecessor observation did not release barrier")
				}
				if tc.outcome == "remove" {
					if held || next.Command == nil || next.Command.RequestType != "RemoveProfile" {
						t.Fatal("withdrawn layer retained command ownership or did not queue removal")
					}
					stable()
					var removed bool
					if err := pool.QueryRow(ctx, `SELECT NOT desired_present AND profile_declaration_id IS NULL FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&removed); err != nil || !removed {
						t.Fatalf("reconciliation revived withdrawn layer: %v", err)
					}
					return
				}
				if tc.outcome == "absent" || tc.outcome == "DDM" {
					if !absent || (next.Command != nil && next.Command.RequestType == "InstallProfile") {
						t.Fatal("absent profile retained command ownership")
					}
					if err := store.Reconcile(ctx); err != nil {
						t.Fatal(err)
					}
					if err := worker.Tick(ctx); err != nil {
						t.Fatal(err)
					}
					if err := pool.QueryRow(ctx, `SELECT desired_route, transition_state FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&route, &state); err != nil {
						t.Fatal(err)
					}
					if route != "declarative" || state != "declarative_apply_pending" {
						t.Fatalf("after command ownership ended: route=%s state=%s", route, state)
					}
					stable()
					var command string
					if err := pool.QueryRow(ctx, `SELECT o.command_uuid FROM mdm_profile_assignments a
JOIN mdm_profile_command_ownership o ON o.assignment_id=a.id AND o.generation=a.generation AND o.profile_id=a.desired_profile_id AND o.declaration_id=a.profile_declaration_id
JOIN mdm_declaration_assignments d ON d.enrolment_id=a.enrolment_id AND d.declaration_id=a.profile_declaration_id
WHERE a.enrolment_id=$1`, e).Scan(&command); err != nil {
						t.Fatal(err)
					}
					served, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
					if err != nil || served.Command == nil || served.Command.RequestType != "DeclarativeManagement" || served.Command.UUID != command {
						t.Fatalf("expected current declaration command: %v", err)
					}
					return
				}
				if !held {
					t.Fatal("predecessor observation lost the witnessed command-owned profile")
				}
			}
			if err == nil && next.Command != nil && next.Command.RequestType == "DeclarativeManagement" {
				next, err = queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
			}
			if err != nil || next.Command == nil || next.Command.RequestType != "InstallProfile" {
				t.Fatalf("expected InstallProfile: %v %v", next.Command, err)
			}
			var payload []byte
			if err := pool.QueryRow(ctx, `SELECT raw_payload FROM mdm_commands WHERE command_uuid=$1`, next.Command.UUID).Scan(&payload); err != nil {
				t.Fatal(err)
			}
			var install struct{ Command struct{ Payload []byte } }
			if err := plist.Unmarshal(payload, &install); err != nil || !bytes.Equal(install.Command.Payload, raw) || !bytes.Contains(raw, []byte("Calendar")) {
				t.Fatalf("missing changed PPPC payload: %v", err)
			}
			next, err = queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
			if err == nil && next.Command != nil && next.Command.RequestType == "DeclarativeManagement" {
				next, err = queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
			}
			if err != nil || next.Command == nil || next.Command.RequestType != "ProfileList" {
				t.Fatalf("expected ProfileList after install: %v", err)
			}
			list, err := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": profiles.LayerPPPCProfileIdentifier, "PayloadUUID": profileUUID}}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: list}); err != nil {
				t.Fatal(err)
			}
			var effective bool
			if err := pool.QueryRow(ctx, `SELECT effective_profile_id=desired_profile_id AND effective_route='imperative' AND transition_state='effective' FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&effective); err != nil || !effective {
				t.Fatalf("changed layer not effective: %v", err)
			}
			stable()
		})
	}
}
