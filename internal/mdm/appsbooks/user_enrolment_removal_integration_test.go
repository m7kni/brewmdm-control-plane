package appsbooks

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/micromdm/plist"
)

// Remove when unassigned works on a personal iPhone under User Enrolment, for a
// direct assignment and for a group's: the device is asked whether it manages the
// app, and is then sent RemoveApplication. A licence change still in progress for
// the person holds the removal back, as one for a serial number does (#4395).
func TestRemoveWhenUnassignedOnUserEnrolment(t *testing.T) {
	testRemoveWhenUnassigned(t, false)
}

func TestLateManagementCheckAfterRequesterClosure(t *testing.T) {
	testRemoveWhenUnassigned(t, true)
}

func testRemoveWhenUnassigned(t *testing.T, lateDirect bool) {
	f := newCatalogueStoreFixture(t)
	f.freshen(t)
	const managementApp, account = "app.example.management", "person@example.test"
	asset := Asset{AdamID: "123456", PricingParam: "STDQ"}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	yes := true
	page := f.observe(t, true, time.Now().UTC().Add(-time.Minute))
	page.Size, page.UnlimitedAssets = 1, []AssetDetails{{AdamID: asset.AdamID, PricingParam: asset.PricingParam, ProductType: "App", DeviceAssignable: &yes, Revocable: &yes, SupportedPlatforms: []string{"iOS"}}}
	if _, err := f.record(page); err != nil {
		t.Fatal(err)
	}
	if err := recordBundle(f.ctx, f.h.ApplicationPool(), ContentMetadata{AdamID: asset.AdamID, BundleID: managementApp, Name: "Fixture", Kind: "iosSoftware"}); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
VALUES('mdm.managementApp.bundleId',to_jsonb($1::text),1,$2,$3,clock_timestamp())`, managementApp, f.session.UserID, f.session.ID)
	person := uuid.New()
	exec(`INSERT INTO mdm_apps_books_users(id,unit_id,account,state,next_at) VALUES($1,$2,$3,'associated',clock_timestamp())`, person, f.uid, account)

	queue := command.NewPostgresQueue(f.h.ApplicationPool())
	send := func(enrolment uuid.UUID, result command.Result) command.Reply {
		t.Helper()
		reply, err := queue.ReportAndNext(f.ctx, enrolment, result)
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	// install gives the assigned device the app: the command is sent and acknowledged.
	install := func(enrolment uuid.UUID) {
		t.Helper()
		if err := f.tx(func(tx pgx.Tx) error {
			scope, err := mdm.LockTargetMutationScope(f.ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
			if err != nil {
				return err
			}
			queued, err := command.QueueManagedAppInstall(f.ctx, tx, scope, enrolment, json.RawMessage(`{"iTunesStoreID":123456,"Options":{"PurchaseMethod":1}}`), time.Now().UTC())
			if err != nil {
				return err
			}
			_, err = tx.Exec(f.ctx, `INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,client_user_id,queue_id,queued_at,queued_authentication_generation)
 SELECT gen_random_uuid(),$1,$2,$3,e.id,$5::uuid,$6,clock_timestamp(),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$4`,
				f.uid, asset.AdamID, asset.PricingParam, enrolment, person.String(), queued)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		sent := send(enrolment, command.Result{Status: "Idle"})
		if sent.Command == nil || sent.Command.RequestType != "InstallApplication" {
			t.Fatalf("the install was not sent: %+v", sent.Command)
		}
		send(enrolment, command.Result{Status: "Acknowledged", CommandUUID: sent.Command.UUID})
	}
	// removed plays the device: it reports the app managed and is told to remove it.
	removed := func(enrolment uuid.UUID, late bool) {
		t.Helper()
		probe := send(enrolment, command.Result{Status: "Idle"})
		if probe.Command == nil || probe.Command.RequestType != "ManagedApplicationList" {
			t.Fatalf("no management check was sent to the personal iPhone: %+v", probe.Command)
		}
		if late {
			exec(`UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, f.session.UserID)
			if again := send(enrolment, command.Result{Status: "Idle"}); again.Command != nil {
				t.Fatal("repeated a closed check")
			}
			exec(`UPDATE users SET state='active',disabled_at=NULL WHERE id=$1`, f.session.UserID)
		}
		var channel string
		if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
			t.Fatal(err)
		}
		raw, err := plist.Marshal(map[string]any{"Status": "Acknowledged", "CommandUUID": probe.Command.UUID, "EnrollmentID": channel,
			"ManagedApplicationList": map[string]any{managementApp: map[string]string{"Status": "Managed"}}})
		if err != nil {
			t.Fatal(err)
		}
		remove := send(enrolment, command.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: raw})
		var wire struct{ Command struct{ Identifier string } }
		if remove.Command == nil || remove.Command.RequestType != "RemoveApplication" || plist.Unmarshal(remove.Body, &wire) != nil || wire.Command.Identifier != managementApp {
			t.Fatalf("the personal iPhone was not told to remove the app: %+v", remove.Command)
		}
	}

	t.Run("direct assignment", func(t *testing.T) {
		phone := f.seedUserEnrolment(t, account)
		edit := func(edit DeviceAssignmentEdit) (DeviceAssignmentResult, error) {
			return f.service.EditDeviceAssignment(f.ctx, f.session, f.uid, asset, phone, edit)
		}
		if _, err := edit(DeviceAssignmentEdit{Assigned: true, RemoveOnUnassign: &yes}); err != nil {
			t.Fatal(err)
		}
		install(phone)

		holder := Assignment{AdamID: asset.AdamID, PricingParam: asset.PricingParam, SerialNumber: person.String()}
		job := f.prepare(t, Associate, "fixture-event-person", []Assignment{holder})
		var blocker *command.ManagedAppRemovalBlocker
		if _, err := edit(DeviceAssignmentEdit{PreviewRemoval: true}); !errors.As(err, &blocker) || blocker.Kind != "licence" {
			t.Fatalf("a licence change in progress for the person did not hold the removal back: %v", err)
		}
		if err := f.tx(func(tx pgx.Tx) error {
			if err := confirmAssignment(f.ctx, tx, f.uid, job, Associate, holder); err != nil {
				return err
			}
			return finishJob(f.ctx, tx, job)
		}); err != nil {
			t.Fatal(err)
		}

		review, err := edit(DeviceAssignmentEdit{PreviewRemoval: true})
		if err != nil || review.Preview == nil || review.Preview.EnrolmentID != phone || review.Preview.BundleIdentifier != managementApp {
			t.Fatalf("removal preview: %+v %v", review.Preview, err)
		}
		actor := f.session.UserID

		token, use := uuid.New(), uuid.New()
		exec(`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'custody request',sha256(uuid_send($1)),$2,now(),now()+interval '1 hour')`, token, actor)
		exec(`INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations'),($1,'agent:device-secrets')`, token)
		exec(`INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at)
 VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'POST /test',now())`, use, actor, token)
		delegated := auth.Session{UserID: actor, AgentGrant: &auth.AgentGrant{TokenID: token, UseID: use, Capability: authz.OperationsCreate}}
		ctx := audit.WithAgentUse(auth.WithAdmittedAgent(t.Context(), delegated), use)

		if !lateDirect {
			ctx, delegated = f.ctx, f.session
		}
		result, err := f.service.EditDeviceAssignment(ctx, delegated, f.uid, asset, phone, DeviceAssignmentEdit{Confirmation: review.Preview.Confirmation})
		if err != nil || result.Receipt == nil || result.Receipt.ChecksQueued != 1 {
			t.Fatalf("removal confirmation: %+v %v", result.Receipt, err)
		}
		if lateDirect {
			var seen bool
			if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT FROM mdm_commands c JOIN mdm_enrolment_queue q ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='ManagedApplicationList' AND c.agent_use_id=$2)`, phone, use).Scan(&seen); err != nil || !seen {
				t.Fatalf("management check credential: %t %v", seen, err)
			}
		}
		removed(phone, lateDirect)
	})

	t.Run("group assignment", func(t *testing.T) {
		phone, group := f.seedUserEnrolment(t, account), f.seedGroup(t, "Personal devices")
		exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, phone)
		assign := func(groups, removal []string) {
			t.Helper()
			if err := f.service.ReplaceInstallAssignment(f.ctx, f.session, f.unit.ID, asset.AdamID, asset.PricingParam, groups, nil, "required", removal, nil, nil); err != nil {
				t.Fatal(err)
			}
		}
		assign([]string{group.String()}, []string{group.String()})
		install(phone)
		assign(nil, nil)
		removed(phone, false)
	})
}
