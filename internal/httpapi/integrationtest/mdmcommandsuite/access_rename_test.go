package mdmcommandsuite

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/devicename"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

func TestAccessGroupRenameBeforeRulePoll(t *testing.T) {
	for _, change := range []string{"rule", "Git rule", "template", "Git template", "scope"} {
		t.Run(change, func(t *testing.T) { checkRenamePoll(t, change) })
	}
}

func checkRenamePoll(t *testing.T, change string) {
	_, _, _, h := settingsCommandsRouter(t)
	ctx := t.Context()
	s, owner, _ := settingsNamedService(ctx, t, h)
	settingsExec(t, h, `UPDATE mdm_enrolments SET supervised=true; UPDATE mdm_devices SET model_family='iPad'`)
	actor := auth.Session{UserID: uuid.NewString(), ID: uuid.NewString(), Scope: auth.GeneralSession}
	pool := h.ApplicationPool()
	token, csrf := profileRemovalHTTPDigest("brewmdm.session-token/v1", []byte(actor.ID)), profileRemovalHTTPDigest("brewmdm.session-csrf/v1", []byte(actor.ID))
	if _, err := pool.Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'operator','active')`, actor.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sessions (id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES ($1,$2,'general',$3,$4,now(),now(),'infinity','infinity')`, actor.ID, actor.UserID, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, pool, actor.ID)
	root := testdb.EnrolmentAccessGroup(t, h, owner.UserID, actor.UserID, settingsTestEnrolment)
	scope := access.NewService(pool, audit.NewPostgresAppender())
	switch change {
	case "scope":
		// The requester has fleet-wide access at enqueue, then becomes scoped.
		if err := scope.SetDeviceGroupScope(ctx, owner, actor.UserID, nil); err != nil {
			t.Fatal(err)
		}
		testdb.SetAccessRule(t, h, owner.UserID, root, `{"predicate":{"fact":"device_name","op":"equals","value":"Office"}}`)
	case "Git rule", "template", "Git template":
		// This iPad command sets only DeviceName. A hostname rule leaves it
		// available until the change activates another naming dependency.
		testdb.SetAccessRule(t, h, owner.UserID, root, `{"predicate":{"fact":"hostname","op":"equals","value":"Office"}}`)
	}
	id := uuid.MustParse(settingsTestEnrolment)
	enqueue := func(by auth.Session, name string) string {
		t.Helper()
		receipt, err := s.Enqueue(ctx, by, id, settings.Request{Command: settings.CommandSettings, Item: settings.ItemDeviceName, DeviceName: name}, uuid.NewString())
		if err != nil {
			t.Fatal(err)
		}
		return receipt.CommandUUID.String()
	}
	q := command.NewPostgresQueue(pool)
	sent := enqueue(actor, "Already sent")
	first, err := q.ReportAndNext(ctx, id, command.Result{Status: "Idle"})
	if err != nil || first.Command == nil || first.Command.UUID != sent {
		t.Fatalf("initial offer: %v", err)
	}
	limited := enqueue(actor, "Office")
	allowed := enqueue(owner, "Library")
	off := false
	other, err := s.Enqueue(ctx, actor, id, settings.Request{Command: settings.CommandSettings, Item: "DataRoaming", Enabled: &off}, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	// Template renders enqueue the same Settings payload without a manual receipt.
	auto := uuid.NewString()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": auto, "Command": devicename.Fields("Template")})
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Enqueue(ctx, command.QueueCommand{EnrolmentID: id, UUID: auto, RequestType: devicename.Command, Raw: raw, ExpiresAt: time.Now().Add(command.DefaultCommandTTL)}); err != nil {
		t.Fatal(err)
	}
	gs := groups.NewService(pool, groups.Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 4096, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 8})
	rule := groups.Rule{Predicate: &groups.Predicate{Fact: "device_name", Op: "equals", Value: "Office"}}
	key := runtimesettings.ADEDeviceNameTemplate.Key()
	template := json.RawMessage(`"Lab-{{ASSET_TAG}}"`)
	cause, subject, wantReason := "device-group.rule.changed", root, `"Cancelled by a device group rule change"`
	if change == "template" || change == "Git template" {
		cause, subject, wantReason = "settings.runtime.changed", "", `"Cancelled by a device name template change"`
	}
	switch change {
	case "rule":
		err = gs.SetRule(ctx, groups.SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: root, Rule: rule})
	case "scope":
		cause, subject, wantReason = "access.user.device-scope.changed", actor.UserID, `"Cancelled by a device access change"`
		err = scope.SetDeviceGroupScope(ctx, owner, actor.UserID, []string{root})
	case "template":
		_, err = runtimesettings.NewStore(pool, runtimesettings.Shipped).Update(ctx, owner, key, template, 0)
	case "Git rule", "Git template":
		err = pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.Serializable}, func(tx pgx.Tx) error {
			if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
				return err
			}
			by := runtimesettings.GitActor{User: uuid.MustParse(owner.UserID), Session: uuid.MustParse(owner.ID)}
			if change == "Git rule" {
				return gs.SetRuleTx(ctx, tx, uuid.MustParse(root), by.User, rule)
			}
			return runtimesettings.ApplyGit(ctx, tx, by, key, template)
		})
	}
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{sent: "in_flight", other.CommandUUID.String(): "queued", auto: "queued"} {
		var got string
		if err := pool.QueryRow(ctx, `SELECT q.state FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, key).Scan(&got); err != nil || got != want {
			t.Errorf("expected %s, got %s: %v", want, got, err)
		}
	}
	ack, err := plist.Marshal(map[string]string{"Status": "Acknowledged", "CommandUUID": sent, "UDID": "settings-device"})
	if err != nil {
		t.Fatal(err)
	}
	reply, err := q.ReportAndNext(ctx, id, command.Result{Status: "Acknowledged", CommandUUID: sent, Raw: ack})
	if err != nil {
		t.Fatal(err)
	}
	if reply.Command == nil || reply.Command.UUID != allowed {
		t.Error("poll must deliver the fleet-wide rename first")
	}
	var state string
	var audited bool
	if err := pool.QueryRow(ctx, `SELECT q.state, EXISTS (SELECT FROM audit_events a JOIN audit_events cause ON cause.actor_user_id=a.actor_user_id AND cause.occurred_at=a.occurred_at
 WHERE a.event_type='mdm.command.cancelled' AND a.data->>'queueId'=q.id::text AND a.subject_id=q.enrolment_id AND cause.event_type=$2 AND ($3::text='' OR cause.subject_id::text=$3))
 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, limited, cause, subject).Scan(&state, &audited); err != nil {
		t.Fatal(err)
	}
	if state != "cancelled" || !audited {
		t.Errorf("limited rename state %s, cancellation and change audit pair %t", state, audited)
	}

	timeline, err := auditexport.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	page, err := timeline.Timeline(ctx, auditexport.TimelineQuery{EventNames: []string{"mdm.command.cancelled"}})
	if err != nil || len(page.Items) != 1 || page.Items[0].Changes == nil || string(page.Items[0].Changes.After) != wantReason {
		t.Errorf("cancellation must name the activating change in the audit timeline: %d events, %v", len(page.Items), err)
	}
}
