package layercompose

import (
	"context"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

func TestLayerPauseBlocksNewDecisionsButExistingProfileReachesEffect(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	session := layerSession(t, h, "admin")
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), v, nil)
	if _, err := a.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "privacy", ProfileRaw: q4Profile()}, "pause-delivery-privacy"); err != nil {
		t.Fatal(err)
	}
	delivery := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	worker := NewWorker(h.ApplicationPool(), delivery, nil)
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_layer_control SET composer_paused=true,reason='rehearsal',changed_by_user_id=$1,changed_at=clock_timestamp()`, session.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "future tombstone", AbsentKeys: []string{"opaque/profile/com.example.future"}}, "pause-future-tombstone"); err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var pending int
	var generation int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT head.accepted_generation,(SELECT count(*) FROM mdm_layer_triggers WHERE enrolment_id=$1) FROM mdm_layer_device_state head WHERE head.enrolment_id=$1`, e).Scan(&generation, &pending); err != nil {
		t.Fatal(err)
	}
	if generation != 1 || pending == 0 {
		t.Fatalf("paused decisions advanced: generation=%d pending=%d", generation, pending)
	}
	var identifier, uuidText string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile_identifier,profile_uuid::text FROM mdm_profiles WHERE id=(SELECT profile_id FROM mdm_layer_units WHERE enrolment_id=$1)`, e).Scan(&identifier, &uuidText); err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(h.ApplicationPool(), delivery.ObserveCommandResult).WithProfilePollGuard(delivery.GuardQueuedCommands)
	initial, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
	if err != nil || initial.Command == nil {
		t.Fatalf("paused install not delivered: %v %#v", err, initial)
	}
	observed, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: initial.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
	if err != nil || observed.Command == nil || observed.Command.RequestType != "ProfileList" {
		t.Fatalf("missing evidence probe: %v %#v", err, observed)
	}
	raw, err := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": identifier, "PayloadUUID": uuidText}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: observed.Command.UUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
	var effective bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT effective_profile_id=desired_profile_id AND transition_state='effective' FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&effective); err != nil {
		t.Fatal(err)
	}
	if !effective {
		t.Fatal("paused composer blocked existing unit's device-evidence pipeline")
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_layer_control SET composer_paused=false,reason=NULL,changed_by_user_id=NULL,changed_at=clock_timestamp()`); err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT accepted_generation FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	if generation != 2 {
		t.Fatalf("resume did not drain pending authoring: generation=%d", generation)
	}
}
