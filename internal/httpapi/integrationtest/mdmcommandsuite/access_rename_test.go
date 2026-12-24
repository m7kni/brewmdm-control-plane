package mdmcommandsuite

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestAccessGroupRenameBeforeRulePoll(t *testing.T) {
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
	id := uuid.MustParse(settingsTestEnrolment)
	enqueue := func(by auth.Session, name string) string {
		t.Helper()
		receipt, err := s.Enqueue(ctx, by, id, settings.Request{Command: settings.CommandSettings, Item: settings.ItemDeviceName, DeviceName: name}, uuid.NewString())
		if err != nil {
			t.Fatal(err)
		}
		return receipt.CommandUUID.String()
	}
	limited := enqueue(actor, "Office")
	allowed := enqueue(owner, "Library")
	gs := groups.NewService(pool, groups.Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 4096, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 8})
	if err := gs.SetRule(ctx, groups.SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: root, Rule: groups.Rule{Predicate: &groups.Predicate{Fact: "device_name", Op: "equals", Value: "Office"}}}); err != nil {
		t.Fatal(err)
	}
	reply, err := command.NewPostgresQueue(pool).ReportAndNext(ctx, id, command.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	if reply.Command == nil || reply.Command.UUID != allowed {
		t.Error("poll must deliver the fleet-wide rename first")
	}
	var state string
	var audited bool
	if err := pool.QueryRow(ctx, `SELECT q.state, EXISTS (SELECT FROM audit_events a JOIN audit_events cause ON cause.actor_user_id=a.actor_user_id AND cause.occurred_at=a.occurred_at
 WHERE a.event_type='mdm.command.cancelled' AND a.data->>'queueId'=q.id::text AND a.subject_id=q.enrolment_id AND cause.event_type='device-group.rule.changed' AND cause.subject_id=$2)
 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, limited, root).Scan(&state, &audited); err != nil {
		t.Fatal(err)
	}
	if state != "cancelled" || !audited {
		t.Errorf("limited rename state %s, cancellation and rule audit pair %t", state, audited)
	}
}
