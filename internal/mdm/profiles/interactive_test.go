package profiles

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/micromdm/plist"
)

func TestInteractiveProfileDelivery(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"15.0", "27.0"} {
		t.Run(version, func(t *testing.T) {
			h := startProfileSchema(t)
			ctx := context.Background()
			session := seedProfileOwner(ctx, t, h)
			id := seedProfileDeliveryTarget(ctx, t, h)
			pool := h.ApplicationPool()
			if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET os_version=$1`, version); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities='{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy.interactive"],"assets":["com.apple.asset.data"]}}}'::jsonb`); err != nil {
				t.Fatal(err)
			}
			seedProfileCapabilityReport(ctx, t, h, id)
			if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, id); err != nil {
				t.Fatal(err)
			}
			store := NewPostgresStore(pool, audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://profiles.example.test"})
			service, err := NewService(store, fixtureValidator(t))
			if err != nil {
				t.Fatal(err)
			}
			raw := []byte(validProfileXML())
			delivery, err := service.UploadInteractive(ctx, session, id.String(), raw, "interactive-profile-upload", "Optional settings")
			if err != nil {
				t.Fatal(err)
			}
			var name, url, asset, token string
			if err := pool.QueryRow(ctx, `SELECT r.payload->>'VisibleName',COALESCE(r.payload->>'ProfileURL',''),COALESCE(r.payload->>'ProfileAssetReference',''),COALESCE(action.asset_server_token,'')
 FROM mdm_profile_assignments a JOIN mdm_profile_intent_receipts receipt ON receipt.id=a.authority_receipt_id
 JOIN mdm_declarations d ON d.id=a.profile_declaration_id JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id
 JOIN mdm_profile_route_actions action ON action.assignment_id=a.id AND action.generation=a.generation
 WHERE a.id=$1 AND a.presentation='interactive' AND receipt.presentation=a.presentation AND receipt.visible_name=a.visible_name AND d.declaration_type='com.apple.configuration.legacy.interactive'`, delivery.AssignmentID).Scan(&name, &url, &asset, &token); err != nil {
				t.Fatal(err)
			}
			if name != "Optional settings" || (version == "27.0") != (asset != "" && token != "") || (url != "") != (version == "15.0") {
				t.Fatalf("name=%q url=%q asset=%q token=%q", name, url, asset, token)
			}
			if _, err := service.UploadInteractive(ctx, session, id.String(), raw, "interactive-profile-upload", "Changed"); err == nil {
				t.Fatal("replayed different offer")
			}
			removal, err := service.Remove(ctx, session, id.String(), delivery.ProfileIdentifier, "withdraw-interactive-profile")
			if err != nil {
				t.Fatal(err)
			}
			queue := mdmcommand.NewPostgresQueue(pool, store.ObserveCommandResult)
			pre, err := queue.ReportAndNext(ctx, id, mdmcommand.Result{Status: "Idle"})
			if err != nil || pre.Command == nil || pre.Command.RequestType != "ProfileList" || pre.Command.UUID != removal.CommandUUID {
				t.Fatalf("expected pre-withdrawal ProfileList: %#v %v", pre, err)
			}
			absent, err := plist.Marshal(map[string]any{"ProfileList": []any{}})
			if err != nil {
				t.Fatal(err)
			}
			// Each device reply owns its bytes; the queue clears them after processing.
			sync, err := queue.ReportAndNext(ctx, id, mdmcommand.Result{Status: "Acknowledged", CommandUUID: pre.Command.UUID, Raw: append([]byte(nil), absent...)})
			if err != nil || sync.Command == nil || sync.Command.RequestType != "DeclarativeManagement" {
				t.Fatalf("uninstalled offer should withdraw: %#v %v", sync, err)
			}
			var count int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id WHERE d.origin='profile_route' AND a.enrolment_id=$1`, id).Scan(&count); err != nil || count != 0 {
				t.Fatalf("remaining profile declarations=%d: %v", count, err)
			}

			var channel string
			if err := pool.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, id).Scan(&channel); err != nil {
				t.Fatal(err)
			}
			engine := declarative.NewPostgresEngine(pool, false)
			withdrawn, err := engine.Serve(ctx, declarative.Request{EnrolmentID: id, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: "declaration-items"})
			var manifest declarative.Manifest
			if err != nil || json.Unmarshal(withdrawn.Body, &manifest) != nil || len(manifest.Declarations.Activations)+len(manifest.Declarations.Configurations)+len(manifest.Declarations.Assets) != 0 {
				t.Fatalf("served manifest still has the offer chain: %s, %v", withdrawn.Body, err)
			}
			probe, err := queue.ReportAndNext(ctx, id, mdmcommand.Result{Status: "Acknowledged", CommandUUID: sync.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
			if err != nil || probe.Command == nil || probe.Command.RequestType != "ProfileList" || probe.Command.UUID == pre.Command.UUID {
				t.Fatalf("expected fresh post-manifest ProfileList: %#v %v", probe, err)
			}
			checkWithdrawal := func(phase, wantState, wantDeclaration string) {
				t.Helper()
				var state, declaration string
				var generation int64
				var present, effective bool
				if err := pool.QueryRow(ctx, `SELECT transition_state,COALESCE(profile_declaration_id::text,''),generation,desired_present,effective_profile_id IS NOT NULL OR effective_route IS NOT NULL
FROM mdm_profile_assignments WHERE id=$1`, delivery.AssignmentID).Scan(&state, &declaration, &generation, &present, &effective); err != nil {
					t.Fatal(err)
				}
				if state != wantState || declaration != wantDeclaration || generation != delivery.Generation+1 || present || effective {
					t.Fatalf("%s: state=%s declaration=%q generation=%d desired_present=%v effective=%v; want state=%s declaration=%q generation=%d with no desired or effective profile", phase, state, declaration, generation, present, effective, wantState, wantDeclaration, delivery.Generation+1)
				}
			}
			checkWithdrawal("before the second observation", "removal_verification_pending", delivery.DeclarationID)
			last, err := queue.ReportAndNext(ctx, id, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: append([]byte(nil), absent...)})
			if err != nil || last.Command != nil {
				t.Fatalf("withdrawal must not issue a native command: %#v %v", last, err)
			}
			checkWithdrawal("terminal withdrawal after fresh absence", "absent", "")
		})
	}
}
