package layercompose

import (
	"context"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

func TestLayerPPPCStaleProfileListCannotAdvanceChangedContent(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), v, nil)
	session := layerSession(t, h, "admin")
	created, err := a.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "privacy", ProfileRaw: q4Profile()}, "stale-pppc-create")
	if err != nil {
		t.Fatal(err)
	}
	delivery := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	worker := NewWorker(h.ApplicationPool(), delivery, nil)
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(h.ApplicationPool(), delivery.ObserveCommandResult).WithProfilePollGuard(delivery.GuardQueuedCommands)
	var oldUUID, identifier string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile_uuid::text,profile_identifier FROM mdm_profiles WHERE id=(SELECT profile_id FROM mdm_layer_units WHERE enrolment_id=$1)`, e).Scan(&oldUUID, &identifier); err != nil {
		t.Fatal(err)
	}
	next, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
	if err != nil || next.Command == nil || next.Command.RequestType != "InstallProfile" {
		t.Fatalf("initial install: %+v %v", next, err)
	}
	next, err = queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
	if err != nil || next.Command == nil || next.Command.RequestType != "ProfileList" {
		t.Fatalf("initial observation: %+v %v", next, err)
	}
	oldList, _ := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": identifier, "PayloadUUID": oldUUID}}})
	if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: oldList}); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT transition_state FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&state); err != nil || state != "effective" {
		t.Fatalf("old PPPC not effective: %s %v", state, err)
	}
	changed := []byte(strings.Replace(string(q4Profile()), "AddressBook", "Calendar", 1))
	if string(changed) == string(q4Profile()) {
		t.Fatal("fixture did not change")
	}
	if _, err := a.Revise(ctx, session, created.AssignmentID, RevisionInput{State: "claim", ProfileRaw: changed}, "stale-pppc-revise"); err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var newUUID string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile_uuid::text FROM mdm_profiles WHERE id=(SELECT profile_id FROM mdm_layer_units WHERE enrolment_id=$1)`, e).Scan(&newUUID); err != nil {
		t.Fatal(err)
	}
	if newUUID == oldUUID {
		t.Fatalf("content change reused UUID %s", oldUUID)
	}
	// A predecessor removal and its witness may precede the new installation.
	for i := 0; i < 8; i++ {
		next, err = queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
		if err != nil || next.Command == nil {
			t.Fatalf("no replacement command at step %d: %+v %v", i, next, err)
		}
		switch next.Command.RequestType {
		case "RemoveProfile":
			if _, err = queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}); err != nil {
				t.Fatal(err)
			}
		case "ProfileList":
			absent, _ := plist.Marshal(map[string]any{"ProfileList": []any{}})
			if _, err = queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: absent}); err != nil {
				t.Fatal(err)
			}
		case "InstallProfile":
			probe, ackErr := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
			if ackErr != nil || probe.Command == nil || probe.Command.RequestType != "ProfileList" {
				t.Fatalf("new install observer: %+v %v", probe, ackErr)
			}
			if _, err = queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: oldList}); err != nil {
				t.Fatal(err)
			}
			if err = h.ApplicationPool().QueryRow(ctx, `SELECT transition_state FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&state); err != nil || state == "effective" {
				t.Fatalf("stale old UUID advanced new PPPC: state=%s err=%v", state, err)
			}
			if err := delivery.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			retry, retryErr := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
			if retryErr != nil || retry.Command == nil || retry.Command.RequestType != "ProfileList" {
				t.Fatalf("fresh observation after stale report: %+v %v", retry, retryErr)
			}
			correct, _ := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": identifier, "PayloadUUID": newUUID}}})
			if _, err = queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: retry.Command.UUID, Raw: correct}); err != nil {
				t.Fatal(err)
			}
			if err = h.ApplicationPool().QueryRow(ctx, `SELECT transition_state FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&state); err != nil || state != "effective" {
				t.Fatalf("correct new UUID failed effect: state=%s err=%v", state, err)
			}
			return
		default:
			t.Fatalf("unexpected replacement command %s", next.Command.RequestType)
		}
	}
	t.Fatal("replacement did not reach new install and observer")
}
