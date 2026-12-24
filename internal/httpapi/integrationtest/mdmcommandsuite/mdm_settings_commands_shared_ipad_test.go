package mdmcommandsuite

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/micromdm/plist"
)

// A Shared iPad takes the SharedDeviceConfiguration item and the LogOutUser
// and DeleteUser commands; an ordinary iPad refuses all three. Receipts and
// audit name the command and item only, never a value or a user name.
func TestMDMSettingsCommandsSharedIPadItemAndUserCommands(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := settingsCommandsRouter(t)
	settingsExec(t, h, `UPDATE mdm_enrolments SET supervised=true; UPDATE mdm_devices SET model_family='iPad'`)
	bodies := []struct{ body, command, item, wire string }{
		{`{"command":"Settings","item":"SharedDeviceConfiguration","sharedDevice":{"residentUsers":4,"temporarySessionOnly":true,"managedAppleAccountDomains":["school.example"],"autoLockTimeSeconds":300}}`,
			"Settings", "SharedDeviceConfiguration", ""},
		{`{"command":"LogOutUser"}`, "LogOutUser", "", "map[RequestType:LogOutUser]"},
		{`{"command":"DeleteUser","userName":"student@school.example","forceDeletion":false}`, "DeleteUser", "", "map[ForceDeletion:false RequestType:DeleteUser UserName:student@school.example]"},
		{`{"command":"DeleteUser","deleteAllUsers":true,"forceDeletion":true}`, "DeleteUser", "", "map[DeleteAllUsers:true ForceDeletion:true RequestType:DeleteUser]"},
	}
	for _, tc := range bodies {
		if response := settingsSend(router, token, csrf, tc.body, "ordinary-ipad-"+uuid.NewString()); response.Code != 400 {
			t.Fatalf("ordinary iPad admitted %s: %d %s", tc.body, response.Code, response.Body.String())
		}
	}
	assertSettingsEffects(t, h, 0)
	settingsExec(t, h, `UPDATE mdm_devices SET shared_ipad=true`)
	for _, refused := range []string{
		`{"command":"Settings","item":"SharedDeviceConfiguration","sharedDevice":{}}`,
		`{"command":"Settings","item":"SharedDeviceConfiguration","sharedDevice":{"autoLockTimeSeconds":119}}`,
		`{"command":"Settings","item":"SharedDeviceConfiguration","sharedDevice":{"residentUsers":2.5}}`,
		`{"command":"Settings","item":"SharedDeviceConfiguration","sharedDevice":{"awaitUserConfiguration":true}}`,
		`{"command":"LogOutUser","userName":"student@school.example"}`,
		`{"command":"DeleteUser","userName":"student@school.example"}`,
		`{"command":"DeleteUser","deleteAllUsers":false,"forceDeletion":false}`,
	} {
		if response := settingsSend(router, token, csrf, refused, "shared-refused-"+uuid.NewString()); response.Code != 400 {
			t.Fatalf("admitted %s: %d %s", refused, response.Code, response.Body.String())
		}
	}
	assertSettingsEffects(t, h, 0)
	for index, tc := range bodies {
		response := settingsSend(router, token, csrf, tc.body, fmt.Sprintf("shared-ipad-key-%04d", index))
		if response.Code != 202 {
			t.Fatalf("%s = %d %s", tc.body, response.Code, response.Body.String())
		}
		var receipt map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil || receipt["command"] != tc.command || (tc.item == "") != (receipt["item"] == nil) {
			t.Fatalf("receipt=%s", response.Body.String())
		}
		var raw, auditData []byte
		if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT c.raw_payload,a.data FROM mdm_commands c JOIN audit_events a ON a.data->>'commandUuid'=c.command_uuid WHERE c.command_uuid=$1`, receipt["commandUuid"]).Scan(&raw, &auditData); err != nil {
			t.Fatal(err)
		}
		var wire map[string]any
		if err := plist.Unmarshal(raw, &wire); err != nil {
			t.Fatal(err)
		}
		if tc.item != "" {
			if !sameSharedDeviceWire(wire["Command"]) {
				t.Fatalf("wire=%v", wire["Command"])
			}
		} else if got := fmt.Sprint(wire["Command"]); got != tc.wire {
			t.Fatalf("wire=%s want %s", got, tc.wire)
		}
		var facts map[string]any
		if err := json.Unmarshal(auditData, &facts); err != nil || len(facts) != 4 || facts["command"] != tc.command || (tc.item == "" && facts["item"] != nil) || (tc.item != "" && facts["item"] != tc.item) {
			t.Fatalf("audit=%s", auditData)
		}
	}
	assertSettingsEffects(t, h, len(bodies))
}

func TestMDMSettingsCommandsSharedIPadAnalytics(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := settingsCommandsRouter(t)
	items := []string{"AppAnalytics", "DiagnosticSubmission"}
	body := func(item string, enabled bool) string {
		return fmt.Sprintf(`{"command":"Settings","item":%q,"enabled":%t}`, item, enabled)
	}
	settingsExec(t, h, `UPDATE mdm_enrolments SET supervised=true`)
	for _, refused := range []struct{ name, change string }{
		{"supervised iPhone", ""},
		{"ordinary iPad", `UPDATE mdm_devices SET model_family='iPad'`},
		{"unsupervised Shared iPad", `UPDATE mdm_devices SET shared_ipad=true; UPDATE mdm_enrolments SET supervised=false`},
		{"without AllowSettings", `UPDATE mdm_enrolments SET supervised=true; UPDATE mdm_issued_access_rights SET rights_mask=8191-2048`},
	} {
		if refused.change != "" {
			settingsExec(t, h, refused.change)
		}
		for _, item := range items {
			if got := settingsSend(router, token, csrf, body(item, false), uuid.NewString()); got.Code != http.StatusBadRequest {
				t.Fatalf("%s accepted %s: %d %s", refused.name, item, got.Code, got.Body.String())
			}
		}
		assertSettingsEffects(t, h, 0)
	}
	settingsExec(t, h, `UPDATE mdm_issued_access_rights SET rights_mask=2048`)
	for _, item := range items {
		for _, fields := range []string{"", `,"enabled":"false"`, `,"enabled":null`, `,"enabled":false,"deviceName":"Lab"`} {
			invalid := fmt.Sprintf(`{"command":"Settings","item":%q%s}`, item, fields)
			if got := settingsSend(router, token, csrf, invalid, uuid.NewString()); got.Code != http.StatusBadRequest {
				t.Fatalf("malformed %s accepted: %d %s", item, got.Code, got.Body.String())
			}
		}
	}
	assertSettingsEffects(t, h, 0)

	pool := h.ApplicationPool()
	queue := command.NewPostgresQueue(pool)
	ctx := t.Context()
	enrolment := uuid.MustParse(settingsTestEnrolment)
	for _, item := range items {
		for _, enabled := range []bool{false, true} {
			queued := settingsQueuedCommand(t, router, token, csrf, h, body(item, enabled))
			id := queued.receipt["commandUuid"].(string)
			want := map[string]any{"CommandUUID": id, "Command": map[string]any{
				"RequestType": "Settings", "Settings": []any{map[string]any{"Item": item, "Enabled": enabled}},
			}}
			if !reflect.DeepEqual(queued.wire, want) {
				t.Fatalf("stored command=%#v want=%#v", queued.wire, want)
			}
			if len(queued.audit) != 4 || queued.audit["schemaVersion"] != float64(1) || queued.audit["commandUuid"] != id || queued.audit["command"] != "Settings" || queued.audit["item"] != item {
				t.Fatalf("%s audit=%v", item, queued.audit)
			}
			if len(queued.receipt) != 6 || queued.receipt["enrolmentId"] != settingsTestEnrolment || queued.receipt["command"] != "Settings" || queued.receipt["item"] != item || queued.receipt["state"] != "queued" || queued.receipt["requestedAt"] == nil {
				t.Fatalf("%s receipt=%v", item, queued.receipt)
			}
			reply, err := queue.ReportAndNext(ctx, enrolment, command.Result{Status: "Idle"})
			if err != nil || reply.Command == nil || reply.Command.UUID != id {
				t.Fatalf("%s queued command was not offered: %v", item, err)
			}
			var offer map[string]any
			if err := plist.Unmarshal(reply.Body, &offer); err != nil || !reflect.DeepEqual(offer, want) {
				t.Fatalf("offer=%#v want=%#v err=%v", offer, want, err)
			}
			ack, err := plist.Marshal(map[string]string{"Status": "Acknowledged", "CommandUUID": id, "UDID": "settings-device"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := queue.ReportAndNext(ctx, enrolment, command.Result{CommandUUID: id, Status: "Acknowledged", Raw: ack}); err != nil {
				t.Fatal(err)
			}
			var state, status string
			if err := pool.QueryRow(ctx, `SELECT state,status FROM mdm_enrolment_command_status WHERE enrolment_id=$1 AND command_uuid=$2`, enrolment, id).Scan(&state, &status); err != nil || state != "acknowledged" || status != "Acknowledged" {
				t.Fatalf("%s state=%s status=%q err=%v", item, state, status, err)
			}
		}
	}
	assertSettingsEffects(t, h, 4)
}

// sameSharedDeviceWire checks the SharedDeviceConfiguration dictionary key by
// key, with the passcode policy nested as Apple defines it.
func sameSharedDeviceWire(command any) bool {
	fields, ok := command.(map[string]any)
	if !ok || fields["RequestType"] != "Settings" {
		return false
	}
	items, ok := fields["Settings"].([]any)
	if !ok || len(items) != 1 {
		return false
	}
	item, ok := items[0].(map[string]any)
	return ok && len(item) == 5 && item["Item"] == "SharedDeviceConfiguration" && fmt.Sprint(item["ResidentUsers"]) == "4" &&
		item["TemporarySessionOnly"] == true && fmt.Sprint(item["ManagedAppleIDDefaultDomains"]) == "[school.example]" &&
		fmt.Sprint(item["PasscodePolicy"]) == "map[AutoLockTime:300]"
}

// The enrolment read lists the Shared iPad actions only for a Shared iPad, and
// the user commands only for an Owner.
func TestMDMSettingsCommandsEnrolmentReadListsSharedIPadActions(t *testing.T) {
	t.Parallel()
	_, _, _, h := settingsCommandsRouter(t)
	ctx := t.Context()
	var sessionID, userID string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id::text,user_id::text FROM sessions`).Scan(&sessionID, &userID); err != nil {
		t.Fatal(err)
	}
	session := auth.Session{ID: sessionID, UserID: userID, Scope: auth.GeneralSession}
	actions := func() map[string]string {
		t.Helper()
		service, err := deviceread.NewService(h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
		if err != nil {
			t.Fatal(err)
		}
		service.WithEnrolmentRuntime(true, true).WithSettingsCommandsRuntime(true)
		detail, err := service.Enrolment(ctx, session, settingsTestEnrolment)
		if err != nil || detail.SettingsCommands == nil {
			t.Fatalf("detail=%+v err=%v", detail, err)
		}
		got := map[string]string{}
		for _, action := range detail.SettingsCommands.Actions {
			reason := ""
			if action.Reason != nil {
				reason = *action.Reason
			}
			got[action.Action] = reason
		}
		return got
	}
	settingsExec(t, h, `UPDATE mdm_enrolments SET supervised=true; UPDATE mdm_devices SET model_family='iPad'`)
	ordinary := actions()
	sharedOnly := []string{"shared-device-configuration", "log-out-user", "delete-user", "app-analytics", "diagnostic-submission"}
	for _, name := range sharedOnly {
		if _, listed := ordinary[name]; listed {
			t.Fatalf("ordinary iPad lists %s: %v", name, ordinary)
		}
	}
	settingsExec(t, h, `UPDATE mdm_devices SET shared_ipad=true`)
	shared := actions()
	if len(shared) != 13 {
		t.Fatalf("Shared iPad actions=%v", shared)
	}
	for _, name := range sharedOnly {
		if reason, listed := shared[name]; !listed || reason != "" {
			t.Fatalf("Shared iPad does not offer %s: %v", name, shared)
		}
	}
	if shared["clear-restrictions-password"] == "" {
		t.Fatalf("Shared iPad offers ClearRestrictionsPassword, which Apple refuses: %v", shared)
	}
	settingsExec(t, h, `UPDATE mdm_issued_access_rights SET rights_mask=8191-2048`)
	withoutRights := actions()
	for _, name := range []string{"app-analytics", "diagnostic-submission"} {
		if withoutRights[name] != "Issued access rights do not permit this action." {
			t.Fatalf("Shared iPad with no AllowSettings: %v", withoutRights)
		}
	}
}

func TestMDMSettingsCommandsAuthenticatedGuestMode(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := settingsCommandsRouter(t)
	settingsExec(t, h, `UPDATE mdm_enrolments SET supervised=true,ade=true; UPDATE mdm_devices SET model_family='iPad',os_version='27.3'`)
	post := func(value string, want int) {
		t.Helper()
		body := `{"command":"Settings","item":"SharedDeviceConfiguration","sharedDevice":{"authenticatedTemporarySession":` + value + `}}`
		if got := settingsSend(router, token, csrf, body, "guest-"+uuid.NewString()); got.Code != want {
			t.Fatalf("guest setting %s = %d want %d: %s", value, got.Code, want, got.Body.String())
		}
	}
	const enable = `{"enabled":true,"useManagedAccountPasswordAsDevicePasscode":false}`
	post(enable, 400) // ordinary iPad
	settingsExec(t, h, `UPDATE mdm_devices SET shared_ipad=true,os_version='27.2.1'`)
	post(enable, 400)
	settingsExec(t, h, `UPDATE mdm_devices SET os_version='27.3'; UPDATE mdm_issued_access_rights SET rights_mask=16`)
	post(enable, 400)
	settingsExec(t, h, `UPDATE mdm_issued_access_rights SET rights_mask=2048`)
	for _, bad := range []string{`null`, `{}`, `{"useManagedAccountPasswordAsDevicePasscode":true}`, `{"enabled":1}`, `{"enabled":true,"useManagedAccountPasswordAsDevicePasscode":null}`, `{"enabled":false,"unknown":true}`} {
		post(bad, 400)
	}
	assertSettingsEffects(t, h, 0)
	queue := command.NewPostgresQueue(h.ApplicationPool())
	poll := func() command.Reply {
		t.Helper()
		reply, err := queue.ReportAndNext(t.Context(), uuid.MustParse(settingsTestEnrolment), command.Result{Status: "Idle"})
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	post(enable, 202)
	settingsExec(t, h, `UPDATE mdm_devices SET shared_ipad=false`)
	if reply := poll(); reply.Command != nil || len(reply.Body) != 0 {
		t.Fatal("sent a queued guest setting after leaving Shared iPad mode")
	}
	settingsExec(t, h, `UPDATE mdm_devices SET shared_ipad=true,os_version='27.3.1'`)
	post(enable, 202)
	assertSettingsEffects(t, h, 2)
	reply := poll()
	var wire map[string]any
	if err := plist.Unmarshal(reply.Body, &wire); err != nil {
		t.Fatal(err)
	}
	const want = "map[RequestType:Settings Settings:[map[AuthenticatedTemporarySession:map[Enabled:true UseManagedAccountPasswordAsDevicePasscode:false] Item:SharedDeviceConfiguration]]]"
	if got := fmt.Sprint(wire["Command"]); got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}
