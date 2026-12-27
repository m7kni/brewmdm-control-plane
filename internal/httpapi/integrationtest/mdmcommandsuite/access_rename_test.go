package mdmcommandsuite

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/devicename"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

func renameOperator(t *testing.T, h *testdb.Harness) auth.Session {
	t.Helper()
	ctx := t.Context()
	actor := auth.Session{UserID: uuid.NewString(), ID: uuid.NewString(), Scope: auth.GeneralSession}
	pool := h.ApplicationPool()
	token, csrf := profileRemovalHTTPDigest("brewmdm.session-token/v1", []byte(actor.ID)), profileRemovalHTTPDigest("brewmdm.session-csrf/v1", []byte(actor.ID))
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id) INSERT INTO access_assignments(user_id,limited,role) SELECT id,false,'operator' FROM person`, actor.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sessions (id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES ($1,$2,'general',$3,$4,now(),now(),'infinity','infinity')`, actor.ID, actor.UserID, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, pool, actor.ID)
	return actor
}

func changeRenameScope(t *testing.T, h *testdb.Harness, owner auth.Session, user string, groups []string) error {
	t.Helper()
	ctx, pool := t.Context(), h.ApplicationPool()
	var request access.AssignmentSet
	err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		current, err := access.ReadAssignments(ctx, tx, user)
		if err != nil {
			return err
		}
		choice := current.Assignments[0].RoleChoice
		choice.Scope = access.Scope{Kind: "fleet"}
		if groups != nil {
			choice.Scope = access.Scope{Kind: "groups", DeviceGroupIDs: groups}
		}
		request = access.AssignmentSet{ExpectedVersion: current.Version, Assignments: []access.RoleChoice{choice}}
		return nil
	})
	if err != nil {
		return err
	}
	_, err = access.NewService(pool, audit.NewPostgresAppender()).SetAssignments(ctx, owner, user, request)
	return err
}

func TestAccessGroupRenameBeforeRulePoll(t *testing.T) {
	for _, change := range []string{"rule", "Git rule", "template", "Git template", "scope", "second scope", "narrow scope", "changed role"} {
		t.Run(change, func(t *testing.T) { checkRenamePoll(t, change) })
	}
}

func checkRenamePoll(t *testing.T, change string) {
	_, _, _, h := settingsCommandsRouter(t)
	ctx := t.Context()
	s, owner, _ := settingsNamedService(ctx, t, h)
	settingsExec(t, h, `UPDATE mdm_enrolments SET supervised=true; UPDATE mdm_devices SET model_family='iPad'`)
	actor := renameOperator(t, h)
	pool := h.ApplicationPool()
	root := testdb.EnrolmentAccessGroup(t, h, owner.UserID, actor.UserID, settingsTestEnrolment)
	switch change {
	case "scope", "second scope", "changed role":
		// The requester has fleet-wide access at enqueue, then becomes scoped.
		if err := changeRenameScope(t, h, owner, actor.UserID, nil); err != nil {
			t.Fatal(err)
		}
		if change == "scope" {
			testdb.SetAccessRule(t, h, owner.UserID, root, `{"predicate":{"fact":"device_name","op":"equals","value":"Office"}}`)
		}
		if change == "second scope" {
			// A different access group already reads names before this person is limited.
			other := renameOperator(t, h)
			theirs := testdb.EnrolmentAccessGroup(t, h, owner.UserID, other.UserID, settingsTestEnrolment)
			testdb.SetAccessRule(t, h, owner.UserID, theirs, `{"predicate":{"fact":"device_name","op":"equals","value":"Office"}}`)
		}
	case "narrow scope":
		// The new scope excludes the enrolment without referencing any name.
		other := renameOperator(t, h)
		root = testdb.DeviceAccessGroup(t, h, owner.UserID, other.UserID, "")
	case "Git rule", "template", "Git template":
		// This iPad command sets only DeviceName. A hostname rule leaves it
		// available before the device name rule is saved.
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
	if err := q.Enqueue(ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: id, UUID: auto, RequestType: devicename.Command, Raw: raw, ExpiresAt: time.Now().Add(command.DefaultCommandTTL)}); err != nil {
		t.Fatal(err)
	}
	cause, subject, wantReason := "device-group.rule.changed", root, `"Cancelled by a device group rule change"`
	if change == "template" || change == "Git template" {
		// Start a template save with a pending manual request and a
		// protected device name, independently of the rule writer.
		testdb.SetAccessRule(t, h, owner.UserID, root, `{"predicate":{"fact":"device_name","op":"equals","value":"Office"}}`)
		cause, subject, wantReason = "settings.runtime.changed", "", `"Cancelled by a device name template change"`
	}
	if change == "changed role" {
		if _, err := pool.Exec(ctx, `UPDATE access_assignments SET role='auditor',current_role_event_id=NULL WHERE user_id=$1`, actor.UserID); err != nil {
			t.Fatal(err)
		}
	}
	switch change {
	case "scope", "second scope", "narrow scope", "changed role":
		cause, subject, wantReason = "access.user.device-scope.changed", actor.UserID, `"Cancelled by a device access change"`
	}
	publishRenameChange(t, h, owner, actor, change, root, "device_name")
	if _, err := s.Enqueue(ctx, actor, id, scopedIPadRenameRequest(), uuid.NewString()); !errors.Is(err, settings.ErrForbidden) {
		t.Errorf("fresh request after %s: %v", change, err)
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

func TestAccessGroupRenameLiveAssignments(t *testing.T) {
	for _, tc := range []struct {
		name, fact      string
		limitedOperator bool
		want            string
	}{
		{"custom only", "hostname", false, "cancelled"},
		{"mixed protected", "device_name", true, "cancelled"},
		{"mixed in scope", "hostname", true, "queued"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, h := settingsCommandsRouter(t)
			ctx, pool := t.Context(), h.ApplicationPool()
			s, owner, _ := settingsNamedService(ctx, t, h)
			settingsExec(t, h, `UPDATE mdm_enrolments SET supervised=true; UPDATE mdm_devices SET model_family='iPad'`)
			actor, other := renameOperator(t, h), renameOperator(t, h)
			group := testdb.EnrolmentAccessGroup(t, h, owner.UserID, other.UserID, settingsTestEnrolment)
			id := uuid.MustParse(settingsTestEnrolment)
			receipt, err := s.Enqueue(ctx, actor, id, scopedIPadRenameRequest(), uuid.NewString())
			if err != nil {
				t.Fatal(err)
			}
			// A fleet-wide reader cannot lend its scope to a limited operator.
			testdb.AssignCustomRole(t, h, owner.UserID, actor.UserID, string(authz.FleetRead))
			if tc.limitedOperator {
				roster := testdb.EnrolmentAccessGroup(t, h, owner.UserID, renameOperator(t, h).UserID, settingsTestEnrolment)
				if _, err := pool.Exec(ctx, `WITH grant_row AS (
 INSERT INTO access_assignments(user_id,role,limited) VALUES($1,$2,true) RETURNING id)
 INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$3 FROM grant_row`, actor.UserID, string(authz.Operator), roster); err != nil {
					t.Fatal(err)
				}
			}
			publishRenameChange(t, h, owner, other, "rule", group, tc.fact)
			var state string
			if err := pool.QueryRow(ctx, `SELECT q.state FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, receipt.CommandUUID.String()).Scan(&state); err != nil || state != tc.want {
				t.Errorf("pending rename: got %s, want %s: %v", state, tc.want, err)
			}
			_, err = s.Enqueue(ctx, actor, id, scopedIPadRenameRequest(), uuid.NewString())
			if tc.want == "queued" && err != nil || tc.want == "cancelled" && !errors.Is(err, settings.ErrForbidden) {
				t.Errorf("fresh rename with pending state %s: %v", tc.want, err)
			}
		})
	}
}

func scopedIPadRenameRequest() settings.Request {
	return settings.Request{Command: settings.CommandSettings, Item: settings.ItemDeviceName, DeviceName: "Office"}
}

// Only Macs receive the derived host name. A protected host name therefore
// leaves an in-scope iPad rename available to the original requester.
func TestAccessGroupAllowedIPadRename(t *testing.T) {
	for _, change := range []string{"rule", "Git rule", "template", "Git template", "another scope", "own scope"} {
		t.Run(change, func(t *testing.T) {
			_, _, _, h := settingsCommandsRouter(t)
			ctx, pool := t.Context(), h.ApplicationPool()
			s, owner, _ := settingsNamedService(ctx, t, h)
			settingsExec(t, h, `UPDATE mdm_enrolments SET supervised=true; UPDATE mdm_devices SET model_family='iPad'`)
			actor, other := renameOperator(t, h), renameOperator(t, h)
			id := uuid.MustParse(settingsTestEnrolment)
			testdb.EnrolmentAccessGroup(t, h, owner.UserID, actor.UserID, settingsTestEnrolment)
			theirs := testdb.EnrolmentAccessGroup(t, h, owner.UserID, other.UserID, settingsTestEnrolment)
			const hostname = `{"predicate":{"fact":"hostname","op":"equals","value":"Office"}}`
			switch change {
			case "template", "Git template":
				testdb.SetAccessRule(t, h, owner.UserID, theirs, hostname)
			case "Git rule":
				testdb.SetAccessRule(t, h, owner.UserID, theirs, `{"predicate":{"fact":"asset_tag","op":"equals","value":"Lab"}}`)
			case "another scope", "own scope":
				if err := changeRenameScope(t, h, owner, other.UserID, nil); err != nil {
					t.Fatal(err)
				}
				testdb.SetAccessRule(t, h, owner.UserID, theirs, hostname)
			}
			queued, err := s.Enqueue(ctx, actor, id, scopedIPadRenameRequest(), uuid.NewString())
			if err != nil {
				t.Fatal(err)
			}
			subject := actor
			if change == "another scope" {
				subject = other
			}
			publishRenameChange(t, h, owner, subject, change, theirs, "hostname")
			if _, err := s.Enqueue(ctx, actor, id, scopedIPadRenameRequest(), uuid.NewString()); err != nil {
				t.Fatalf("fresh iPad rename: %v", err)
			}
			reply, err := command.NewPostgresQueue(pool).ReportAndNext(ctx, id, command.Result{Status: "Idle"})
			if err != nil || reply.Command == nil || reply.Command.UUID != queued.CommandUUID.String() {
				t.Errorf("allowed queued iPad rename must arrive first: %v", err)
			}
		})
	}
}

func publishRenameChange(t *testing.T, h *testdb.Harness, owner, subject auth.Session, change, group, fact string) {
	t.Helper()
	ctx, pool := t.Context(), h.ApplicationPool()
	rule := groups.Rule{Predicate: &groups.Predicate{Fact: fact, Op: "equals", Value: "Office"}}
	value := json.RawMessage(`"Lab-{{ASSET_TAG}}"`)
	key := runtimesettings.ADEDeviceNameTemplate.Key()
	var err error
	switch change {
	case "rule":
		err = renameGroups(h).SetRule(ctx, groups.SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: group, Rule: rule})
	case "template":
		_, err = runtimesettings.NewStore(pool, runtimesettings.Shipped).Update(ctx, owner, key, value, 0)
	case "scope", "second scope", "narrow scope", "changed role", "another scope", "own scope":
		err = changeRenameScope(t, h, owner, subject.UserID, []string{group})
	case "Git rule", "Git template":
		err = pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.Serializable}, func(tx pgx.Tx) error {
			if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
				return err
			}
			by := runtimesettings.GitActor{User: uuid.MustParse(owner.UserID), Session: uuid.MustParse(owner.ID)}
			if change == "Git rule" {
				return renameGroups(h).SetRuleTx(ctx, tx, uuid.MustParse(group), by.User, rule)
			}
			return runtimesettings.ApplyGit(ctx, tx, by, key, value)
		})
	default:
		t.Fatalf("unknown change %s", change)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestAccessGroupApplySnapshotBeforeRename(t *testing.T) {
	_, _, _, h := settingsCommandsRouter(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	s, owner, _ := settingsNamedService(ctx, t, h)
	settingsExec(t, h, `UPDATE mdm_enrolments SET supervised=true; UPDATE mdm_devices SET model_family='iPad'`)
	actor := renameOperator(t, h)
	group := testdb.EnrolmentAccessGroup(t, h, owner.UserID, actor.UserID, settingsTestEnrolment)
	testdb.SetAccessRule(t, h, owner.UserID, group, `{"predicate":{"fact":"asset_tag","op":"equals","value":"Lab"}}`)
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_current_snapshot()`); err != nil {
		t.Fatal(err)
	}
	receipt, err := s.Enqueue(ctx, actor, uuid.MustParse(settingsTestEnrolment), scopedIPadRenameRequest(), uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	apply := func(tx pgx.Tx) error {
		if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
			return err
		}
		return renameGroups(h).SetRuleTx(ctx, tx, uuid.MustParse(group), uuid.MustParse(owner.UserID), groups.Rule{Predicate: &groups.Predicate{Fact: "device_name", Op: "equals", Value: "Office"}})
	}
	err = apply(tx)
	if err == nil {
		err = tx.Commit(ctx)
	}
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "40001" {
		t.Errorf("stale rule apply must retry after a rename: %v", err)
	} else if err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.Serializable}, apply); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := pool.QueryRow(ctx, `SELECT q.state FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, receipt.CommandUUID.String()).Scan(&state); err != nil || state != "cancelled" {
		t.Errorf("rename after Git rule publication: %s, %v", state, err)
	}
}

func renameGroups(h *testdb.Harness) *groups.Service {
	return groups.NewService(h.ApplicationPool(), groups.Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 4096, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 8})
}

// A Git apply takes its snapshot before the group lease. A template save
// must make the apply retry before reading the setting and its protected inputs.
func TestAccessGroupApplySnapshotBeforeTemplate(t *testing.T) {
	for _, change := range []string{"template", "Git template"} {
		t.Run(change, func(t *testing.T) {
			_, _, _, h := settingsCommandsRouter(t)
			ctx, pool := t.Context(), h.ApplicationPool()
			_, owner, _ := settingsNamedService(ctx, t, h)
			actor := renameOperator(t, h)
			group := testdb.EnrolmentAccessGroup(t, h, owner.UserID, actor.UserID, settingsTestEnrolment)
			testdb.SetAccessRule(t, h, owner.UserID, group, `{"predicate":{"fact":"device_name","op":"equals","value":"Office"}}`)
			tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err := tx.Exec(ctx, `SELECT pg_current_snapshot()`); err != nil {
				t.Fatal(err)
			}
			publishRenameChange(t, h, owner, actor, change, group, "device_name")
			check := func(tx pgx.Tx) error {
				if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
					return err
				}
				definition, reason := runtimesettings.GitDefinition(runtimesettings.ADEDeviceNameTemplate.Key())
				if reason != "" {
					t.Fatal(reason)
				}
				live, err := runtimesettings.ReadGit(ctx, tx, definition)
				if err != nil {
					return err
				}
				facts, err := secrettarget.AccessFacts(ctx, tx, actor.UserID)
				if err != nil {
					return err
				}
				if live.Revision != 1 || !facts["asset_tag"] {
					t.Errorf("Git sees template revision %d and asset tag protection %t", live.Revision, facts["asset_tag"])
				}
				return nil
			}
			var pg *pgconn.PgError
			if err := check(tx); !errors.As(err, &pg) || pg.Code != "40001" {
				t.Fatalf("stale Git snapshot must retry: %v", err)
			}
			if err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.Serializable}, check); err != nil {
				t.Fatal(err)
			}
		})
	}
}
