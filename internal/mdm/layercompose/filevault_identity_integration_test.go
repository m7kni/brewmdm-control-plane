package layercompose

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/micromdm/plist"
)

func TestFileVaultStaleProfileListCannotAdvanceCurrentGeneration(t *testing.T) {
	t.Parallel()
	h, service, _, delivery, worker, e, request, first, owner := fileVaultLayerFixture(t)
	ctx := context.Background()
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(h.ApplicationPool(), delivery.ObserveCommandResult).WithProfilePollGuard(delivery.GuardQueuedCommands)
	var oldUUID, identifier string
	var assignment, oldProfile uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT p.profile_uuid::text,p.profile_identifier,u.profile_assignment_id,p.id FROM mdm_layer_units u JOIN mdm_profiles p ON p.id=u.profile_id WHERE u.enrolment_id=$1`, e).Scan(&oldUUID, &identifier, &assignment, &oldProfile); err != nil {
		t.Fatal(err)
	}
	empty := []byte(`<plist version="1.0"><dict/></plist>`)
	list := func(id string) []byte {
		raw, err := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": identifier, "PayloadUUID": id}}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	next, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
	if err != nil || next.Command == nil || next.Command.RequestType != "InstallProfile" {
		t.Fatalf("initial install: %+v %v", next, err)
	}
	next, err = queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: empty})
	if err != nil || next.Command == nil || next.Command.RequestType != "ProfileList" {
		t.Fatalf("initial probe: %+v %v", next, err)
	}
	oldProbe := next.Command.UUID
	if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: oldProbe, Raw: list(oldUUID)}); err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		// Resolve the actual channel rather than assuming a fixture identifier.
		var device string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&device); err != nil {
			t.Fatal(err)
		}
		verdict, err := filevault.ReadVerdict(ctx, h.ApplicationPool(), device, time.Now().UTC())
		if err != nil || verdict.State != want || verdict.Recoverable {
			t.Fatalf("verdict want=%s got=%+v err=%v", want, verdict, err)
		}
	}
	check("enablement_deferred")
	request.DocumentID = first.Document.ID
	request.Payload = []byte(`{"mode":"escrow_only","location":"Desk"}`)
	second, err := service.SaveFileVaultEditor(ctx, owner, request, "filevault-stale-content-revision")
	if err != nil {
		t.Fatal(err)
	}
	if second.Document.ProfileUUID != first.Document.ProfileUUID || second.Document.EscrowUUID != first.Document.EscrowUUID {
		t.Fatal("source document identities changed")
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var newUUID string
	var newProfile uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT p.profile_uuid::text,p.id FROM mdm_layer_units u JOIN mdm_profiles p ON p.id=u.profile_id WHERE u.enrolment_id=$1`, e).Scan(&newUUID, &newProfile); err != nil {
		t.Fatal(err)
	}
	if newUUID == oldUUID || newProfile == oldProfile {
		t.Fatal("changed bytes reused materialized identity")
	}
	check("profile_pending")
	if issued, err := filevault.EnqueueSecurityInfo(ctx, h.ApplicationPool(), e, time.Now().UTC(), true); err != nil || issued {
		t.Fatalf("pending material probe issued=%t err=%v", issued, err)
	}
	reached := false
	for i := 0; i < 8; i++ {
		next, err = queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
		if err != nil || next.Command == nil {
			t.Fatalf("replacement step %d: %+v %v", i, next, err)
		}
		switch next.Command.RequestType {
		case "RemoveProfile":
			if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: empty}); err != nil {
				t.Fatal(err)
			}
		case "ProfileList":
			absent, _ := plist.Marshal(map[string]any{"ProfileList": []any{}})
			if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: absent}); err != nil {
				t.Fatal(err)
			}
		case "InstallProfile":
			probe, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: empty})
			if err != nil || probe.Command == nil || probe.Command.RequestType != "ProfileList" {
				t.Fatalf("B current probe: %+v %v", probe, err)
			}
			if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: list(oldUUID)}); err != nil {
				t.Fatal(err)
			}
			check("profile_pending")
			if issued, err := filevault.EnqueueSecurityInfo(ctx, h.ApplicationPool(), e, time.Now().UTC(), true); err != nil || issued {
				t.Fatalf("stale UUID probe issued=%t err=%v", issued, err)
			}
			if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: oldProbe, Raw: list(newUUID)}); err != nil {
				t.Fatal(err)
			}
			check("profile_pending")
			if err := delivery.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			retry, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
			if err != nil || retry.Command == nil || retry.Command.RequestType != "ProfileList" {
				t.Fatalf("fresh B probe: %+v %v", retry, err)
			}
			if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: retry.Command.UUID, Raw: list(newUUID)}); err != nil {
				t.Fatal(err)
			}
			check("enablement_deferred")
			var desired, effective uuid.UUID
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT desired_profile_id,effective_profile_id FROM mdm_profile_assignments WHERE id=$1`, assignment).Scan(&desired, &effective); err != nil || desired != newProfile || effective != newProfile {
				t.Fatalf("wrong materialized effect desired=%s effective=%s err=%v", desired, effective, err)
			}
			if issued, err := filevault.EnqueueSecurityInfo(ctx, h.ApplicationPool(), e, time.Now().UTC(), true); err != nil || !issued {
				t.Fatalf("current material probe issued=%t err=%v", issued, err)
			}
			reached = true
		default:
			t.Fatalf("unexpected %s", next.Command.RequestType)
		}
		if reached {
			break
		}
	}
	if !reached {
		t.Fatal("did not reach current B observation")
	}
}
