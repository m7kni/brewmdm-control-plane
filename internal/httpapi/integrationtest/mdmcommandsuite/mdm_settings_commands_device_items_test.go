package mdmcommandsuite

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

// BMC-0135.08: the iOS Settings items an Owner sets on a device, and the two
// device commands, each proven through the public route against persisted
// supervision and issued rights.

func settingsWallpaperPNG(t *testing.T) []byte {
	t.Helper()
	picture := image.NewRGBA(image.Rect(0, 0, 4, 4))
	picture.Set(1, 1, color.RGBA{R: 200, A: 255})
	var buffer bytes.Buffer
	if err := png.Encode(&buffer, picture); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

type settingsQueued struct {
	wire    map[string]any
	audit   map[string]any
	receipt map[string]any
}

// settingsQueuedCommand reads back the command, audit facts and receipt
// written for one 202, joined on the command UUID the receipt returned.
func settingsQueuedCommand(t *testing.T, router interface {
	ServeHTTP(w http.ResponseWriter, r *http.Request)
}, token, csrf []byte, h *testdb.Harness, body string) settingsQueued {
	t.Helper()
	response := settingsSend(router, token, csrf, body, "ios-settings-"+uuid.NewString())
	if response.Code != 202 {
		t.Fatalf("enqueue %s = %d %s", body, response.Code, response.Body.String())
	}
	var receipt map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	commandUUID, _ := receipt["commandUuid"].(string)
	var raw, auditData, stored []byte
	var requestType string
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT c.request_type,c.raw_payload,a.data,r.response_json FROM mdm_commands c JOIN audit_events a ON a.data->>'commandUuid'=c.command_uuid AND a.event_type='mdm.settings-command.requested' JOIN mdm_settings_command_receipts r ON convert_from(r.response_json,'UTF8')::jsonb->>'commandUuid'=c.command_uuid WHERE c.command_uuid=$1`, commandUUID).Scan(&requestType, &raw, &auditData, &stored); err != nil {
		t.Fatal(err)
	}
	var result settingsQueued
	if err := plist.Unmarshal(raw, &result.wire); err != nil {
		t.Fatal(err)
	}
	fields, _ := result.wire["Command"].(map[string]any)
	if fields["RequestType"] != requestType || result.wire["CommandUUID"] != commandUUID || len(result.wire) != 2 {
		t.Fatalf("wire envelope=%v request_type=%s", result.wire, requestType)
	}
	if err := json.Unmarshal(auditData, &result.audit); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(stored, &result.receipt); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, response.Body.Bytes()) && !jsonEqual(stored, response.Body.Bytes()) {
		t.Fatalf("stored receipt %s differs from response %s", stored, response.Body.String())
	}
	return result
}

func jsonEqual(a, b []byte) bool {
	var left, right any
	if json.Unmarshal(a, &left) != nil || json.Unmarshal(b, &right) != nil {
		return false
	}
	l, _ := json.Marshal(left)
	r, _ := json.Marshal(right)
	return bytes.Equal(l, r)
}

func settingsExec(t *testing.T, h *testdb.Harness, sql string) {
	t.Helper()
	if _, err := h.MigrationPool().Exec(t.Context(), sql); err != nil {
		t.Fatal(err)
	}
}

func TestMDMSettingsCommandsSupervisedItems(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := settingsCommandsRouter(t)
	wallpaper := settingsWallpaperPNG(t)
	encoded := base64.StdEncoding.EncodeToString(wallpaper)
	cases := []struct {
		item, body string
		want       map[string]any
	}{
		{"DeviceName", `{"command":"Settings","item":"DeviceName","deviceName":"Lab iPhone 7"}`, map[string]any{"Item": "DeviceName", "DeviceName": "Lab iPhone 7"}},
		{"TimeZone", `{"command":"Settings","item":"TimeZone","timeZone":"Europe/London"}`, map[string]any{"Item": "TimeZone", "TimeZone": "Europe/London"}},
		{"Wallpaper", fmt.Sprintf(`{"command":"Settings","item":"Wallpaper","image":%q,"screen":"both"}`, encoded), map[string]any{"Item": "Wallpaper", "Image": wallpaper, "Where": uint64(3)}},
		{"Wallpaper", fmt.Sprintf(`{"command":"Settings","item":"Wallpaper","image":%q,"screen":"lock"}`, encoded), map[string]any{"Item": "Wallpaper", "Image": wallpaper, "Where": uint64(1)}},
		{"Wallpaper", fmt.Sprintf(`{"command":"Settings","item":"Wallpaper","image":%q,"screen":"home"}`, encoded), map[string]any{"Item": "Wallpaper", "Image": wallpaper, "Where": uint64(2)}},
	}
	// Apple marks each of these items supervised-only: an unsupervised device
	// that holds every issued right is still refused, with no effect.
	for _, tc := range cases {
		send := settingsSend(router, token, csrf, tc.body, "unsupervised-"+uuid.NewString())
		if send.Code != 400 {
			t.Fatalf("unsupervised %s = %d %s", tc.item, send.Code, send.Body.String())
		}
	}
	assertSettingsEffects(t, h, 0)
	settingsExec(t, h, `UPDATE mdm_enrolments SET supervised=true`)
	// Every Settings item still needs the issued AllowSettings right.
	settingsExec(t, h, `UPDATE mdm_issued_access_rights SET rights_mask=8191-2048`)
	for _, tc := range cases {
		if send := settingsSend(router, token, csrf, tc.body, "rightless-"+uuid.NewString()); send.Code != 400 {
			t.Fatalf("without AllowSettings %s = %d %s", tc.item, send.Code, send.Body.String())
		}
	}
	assertSettingsEffects(t, h, 0)
	settingsExec(t, h, `UPDATE mdm_issued_access_rights SET rights_mask=8191`)
	for index, tc := range cases {
		queued := settingsQueuedCommand(t, router, token, csrf, h, tc.body)
		fields := queued.wire["Command"].(map[string]any)
		items, ok := fields["Settings"].([]any)
		if !ok || len(fields) != 2 || len(items) != 1 {
			t.Fatalf("%s wire=%v", tc.item, queued.wire)
		}
		selected := items[0].(map[string]any)
		if len(selected) != len(tc.want) {
			t.Fatalf("%s item=%v want=%v", tc.item, selected, tc.want)
		}
		for key, value := range tc.want {
			if got, ok := value.([]byte); ok {
				if !bytes.Equal(selected[key].([]byte), got) {
					t.Fatalf("%s %s differs", tc.item, key)
				}
				continue
			}
			if selected[key] != value {
				t.Fatalf("%s %s=%#v want %#v", tc.item, key, selected[key], value)
			}
		}
		// The audit and the receipt name the item, never the value set.
		if len(queued.audit) != 4 || queued.audit["command"] != "Settings" || queued.audit["item"] != tc.item || queued.audit["schemaVersion"] != float64(1) {
			t.Fatalf("%s audit=%v", tc.item, queued.audit)
		}
		if len(queued.receipt) != 6 || queued.receipt["command"] != "Settings" || queued.receipt["item"] != tc.item || queued.receipt["state"] != "queued" {
			t.Fatalf("%s receipt=%v", tc.item, queued.receipt)
		}
		assertSettingsEffects(t, h, index+1)
	}
	// Roaming and hotspot are unchanged by supervision and still admitted.
	queued := settingsQueuedCommand(t, router, token, csrf, h, `{"command":"Settings","item":"PersonalHotspot","enabled":true}`)
	if queued.audit["item"] != "PersonalHotspot" {
		t.Fatalf("hotspot audit=%v", queued.audit)
	}
	assertSettingsEffects(t, h, len(cases)+1)
	// Bluetooth is a supervised boolean Settings item with the same closed audit.
	queued = settingsQueuedCommand(t, router, token, csrf, h, `{"command":"Settings","item":"Bluetooth","enabled":false}`)
	if queued.audit["item"] != "Bluetooth" || queued.audit["command"] != "Settings" {
		t.Fatalf("bluetooth audit=%v", queued.audit)
	}
	assertSettingsEffects(t, h, len(cases)+2)
}

func TestMDMSettingsCommandsRenameMac(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := settingsCommandsRouter(t)
	settingsExec(t, h, `UPDATE mdm_devices SET operating_system='macOS',platform='macos',model_family='Mac'`)
	const name = `Lab <Mac> & "seven"`
	const body = `{"command":"Settings","item":"DeviceName","deviceName":"Lab <Mac> & \"seven\""}`

	settingsExec(t, h, `UPDATE mdm_issued_access_rights SET rights_mask=8191-2048`)
	if got := settingsSend(router, token, csrf, body, uuid.NewString()); got.Code != 400 {
		t.Fatalf("Mac without AllowSettings: got %d, want 400", got.Code)
	}
	settingsExec(t, h, `UPDATE mdm_issued_access_rights SET rights_mask=8191`)
	for _, refused := range []string{
		`{"command":"Settings","item":"DeviceName","deviceName":"Lab\nMac"}`,
		`{"command":"Settings","item":"DataRoaming","enabled":true}`,
	} {
		if got := settingsSend(router, token, csrf, refused, uuid.NewString()); got.Code != 400 {
			t.Fatalf("invalid rename or unrelated Mac item: got %d, want 400", got.Code)
		}
	}
	assertSettingsEffects(t, h, 0)
	queued := settingsQueuedCommand(t, router, token, csrf, h, body)
	fields := queued.wire["Command"].(map[string]any)
	items, ok := fields["Settings"].([]any)
	if !ok || len(items) != 1 || fields["RequestType"] != "Settings" {
		t.Fatalf("unexpected Mac rename payload: %v", fields)
	}
	item, ok := items[0].(map[string]any)
	if !ok || len(item) != 2 || item["Item"] != "DeviceName" || item["DeviceName"] != name {
		t.Fatalf("Mac rename did not preserve the literal name: %v", items)
	}
	assertSettingsEffects(t, h, 1)
	queued = settingsQueuedCommand(t, router, token, csrf, h, `{"command":"Settings","item":"DeviceName","deviceName":"Studio Mac"}`)
	items = queued.wire["Command"].(map[string]any)["Settings"].([]any)
	if len(items) != 2 || items[0].(map[string]any)["DeviceName"] != "Studio Mac" || items[1].(map[string]any)["Item"] != "HostName" || items[1].(map[string]any)["HostName"] != "Studio-Mac" {
		t.Fatalf("missing Mac names: %v", items)
	}
	assertSettingsEffects(t, h, 2)
}

func TestMDMSettingsCommandsItemValuesAreClosed(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := settingsCommandsRouter(t)
	settingsExec(t, h, `UPDATE mdm_enrolments SET supervised=true`)
	wallpaper := base64.StdEncoding.EncodeToString(settingsWallpaperPNG(t))
	gif := base64.StdEncoding.EncodeToString([]byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;"))
	truncatedPNG := base64.StdEncoding.EncodeToString(settingsWallpaperPNG(t)[:20])
	for _, body := range []string{
		`{"command":"Settings","item":"DeviceName"}`,
		`{"command":"Settings","item":"DeviceName","deviceName":""}`,
		`{"command":"Settings","item":"DeviceName","deviceName":" padded"}`,
		`{"command":"Settings","item":"DeviceName","deviceName":"line\nbreak"}`,
		fmt.Sprintf(`{"command":"Settings","item":"DeviceName","deviceName":%q}`, strings.Repeat("n", 256)),
		`{"command":"Settings","item":"DeviceName","deviceName":"Lab","enabled":true}`,
		`{"command":"Settings","item":"DeviceName","deviceName":"Lab","timeZone":"Europe/London"}`,
		`{"command":"Settings","item":"TimeZone","timeZone":""}`,
		`{"command":"Settings","item":"TimeZone","timeZone":"Local"}`,
		`{"command":"Settings","item":"TimeZone","timeZone":"Mars/Olympus_Mons"}`,
		`{"command":"Settings","item":"TimeZone","timeZone":"../../etc/passwd"}`,
		`{"command":"Settings","item":"TimeZone","timeZone":"Europe/London","deviceName":"Lab"}`,
		fmt.Sprintf(`{"command":"Settings","item":"Wallpaper","image":%q}`, wallpaper),
		fmt.Sprintf(`{"command":"Settings","item":"Wallpaper","image":%q,"screen":"sideways"}`, wallpaper),
		fmt.Sprintf(`{"command":"Settings","item":"Wallpaper","image":%q,"screen":3}`, wallpaper),
		fmt.Sprintf(`{"command":"Settings","item":"Wallpaper","image":%q,"screen":"both"}`, gif),
		fmt.Sprintf(`{"command":"Settings","item":"Wallpaper","image":%q,"screen":"both"}`, truncatedPNG),
		`{"command":"Settings","item":"Wallpaper","image":"not base64!","screen":"both"}`,
		`{"command":"Settings","item":"Wallpaper","screen":"both"}`,
		`{"command":"Settings","item":"VoiceRoaming","enabled":true}`,
		`{"command":"Settings","item":"OrganizationInfo","enabled":true}`,
		`{"command":"Settings","item":"DataRoaming","enabled":true,"deviceName":"Lab"}`,
	} {
		if response := settingsSend(router, token, csrf, body, "closed-"+uuid.NewString()); response.Code != 400 {
			t.Fatalf("admitted %s: %d %s", body, response.Code, response.Body.String())
		}
	}
	assertSettingsEffects(t, h, 0)
}

func TestMDMSettingsCommandsRefreshCellularPlans(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := settingsCommandsRouter(t)
	for _, body := range []string{
		`{"command":"RefreshCellularPlans"}`,
		`{"command":"RefreshCellularPlans","esimServerUrl":""}`,
		`{"command":"RefreshCellularPlans","esimServerUrl":"http://carrier.example.test/esim"}`,
		`{"command":"RefreshCellularPlans","esimServerUrl":"HTTPS://carrier.example.test/esim"}`,
		`{"command":"RefreshCellularPlans","esimServerUrl":"https:///esim"}`,
		`{"command":"RefreshCellularPlans","esimServerUrl":"https://operator@carrier.example.test/esim"}`,
		`{"command":"RefreshCellularPlans","esimServerUrl":"https://carrier.example.test/esim#fragment"}`,
		`{"command":"RefreshCellularPlans","esimServerUrl":"https://carrier.example.test/e sim"}`,
		`{"command":"RefreshCellularPlans","esimServerUrl":"carrier.example.test/esim"}`,
		fmt.Sprintf(`{"command":"RefreshCellularPlans","esimServerUrl":"https://carrier.example.test/%s"}`, strings.Repeat("a", 2048)),
		`{"command":"RefreshCellularPlans","item":"DataRoaming","esimServerUrl":"https://carrier.example.test/esim"}`,
		`{"command":"RefreshCellularPlans","esimServerUrl":"https://carrier.example.test/esim","confirmation":"x"}`,
	} {
		if response := settingsSend(router, token, csrf, body, "esim-"+uuid.NewString()); response.Code != 400 {
			t.Fatalf("admitted %s: %d %s", body, response.Code, response.Body.String())
		}
	}
	assertSettingsEffects(t, h, 0)
	// Apple requires no supervision and no access right for this command:
	// the unsupervised fixture is admitted, while User Enrollment stays refused.
	const url = "https://carrier.example.test:8443/esim/refresh?plan=1"
	queued := settingsQueuedCommand(t, router, token, csrf, h, fmt.Sprintf(`{"command":"RefreshCellularPlans","esimServerUrl":%q}`, url))
	fields := queued.wire["Command"].(map[string]any)
	if len(fields) != 2 || fields["eSIMServerURL"] != url {
		t.Fatalf("wire=%v", queued.wire)
	}
	if len(queued.audit) != 4 || queued.audit["command"] != "RefreshCellularPlans" || queued.audit["item"] != nil {
		t.Fatalf("audit=%v", queued.audit)
	}
	if _, has := queued.audit["item"]; !has {
		t.Fatalf("audit omits the closed item key: %v", queued.audit)
	}
	if len(queued.receipt) != 6 || queued.receipt["command"] != "RefreshCellularPlans" || queued.receipt["item"] != nil {
		t.Fatalf("receipt=%v", queued.receipt)
	}
	if strings.Contains(string(mustJSON(t, queued.audit)), "carrier") || strings.Contains(string(mustJSON(t, queued.receipt)), "carrier") {
		t.Fatal("carrier URL leaked into audit or receipt")
	}
	assertSettingsEffects(t, h, 1)
	settingsExec(t, h, `UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device'`)
	if response := settingsSend(router, token, csrf, fmt.Sprintf(`{"command":"RefreshCellularPlans","esimServerUrl":%q}`, url), "esim-ue-"+uuid.NewString()); response.Code != 400 {
		t.Fatalf("User Enrollment admitted: %d %s", response.Code, response.Body.String())
	}
	assertSettingsEffects(t, h, 1)
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestMDMSettingsCommandsClearRestrictionsPasswordNeedsConfirmation(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := settingsCommandsRouter(t)
	confirm := "CLEAR RESTRICTIONS PASSWORD " + settingsTestEnrolment
	body := fmt.Sprintf(`{"command":"ClearRestrictionsPassword","confirmation":%q}`, confirm)
	// Supervised-only in Apple's schema.
	if response := settingsSend(router, token, csrf, body, "clear-unsupervised-"+uuid.NewString()); response.Code != 400 {
		t.Fatalf("unsupervised admitted: %d %s", response.Code, response.Body.String())
	}
	settingsExec(t, h, `UPDATE mdm_enrolments SET supervised=true`)
	for _, refused := range []string{
		`{"command":"ClearRestrictionsPassword"}`,
		`{"command":"ClearRestrictionsPassword","confirmation":""}`,
		`{"command":"ClearRestrictionsPassword","confirmation":"CLEAR RESTRICTIONS PASSWORD"}`,
		`{"command":"ClearRestrictionsPassword","confirmation":"clear restrictions password ` + settingsTestEnrolment + `"}`,
		`{"command":"ClearRestrictionsPassword","confirmation":"CLEAR PASSCODE ` + settingsTestEnrolment + `"}`,
		fmt.Sprintf(`{"command":"ClearRestrictionsPassword","item":"DataRoaming","confirmation":%q}`, confirm),
		fmt.Sprintf(`{"command":"ClearRestrictionsPassword","confirmation":%q,"enabled":true}`, confirm),
	} {
		response := settingsSend(router, token, csrf, refused, "clear-refused-"+uuid.NewString())
		if response.Code != 400 {
			t.Fatalf("admitted %s: %d %s", refused, response.Code, response.Body.String())
		}
	}
	wrongEnrolment := `{"command":"ClearRestrictionsPassword","confirmation":"CLEAR RESTRICTIONS PASSWORD 44444444-4444-4444-8444-444444444444"}`
	mismatch := settingsSend(router, token, csrf, wrongEnrolment, "clear-mismatch-"+uuid.NewString())
	var failure struct {
		Error     string `json:"error"`
		Parameter string `json:"parameter"`
	}
	if err := json.Unmarshal(mismatch.Body.Bytes(), &failure); mismatch.Code != http.StatusBadRequest || err != nil || failure.Error != "invalid-request" || failure.Parameter != "confirmation" {
		t.Fatalf("confirmation mismatch=%d %s err=%v", mismatch.Code, mismatch.Body.String(), err)
	}
	assertSettingsEffects(t, h, 0)
	// ClearRestrictionsPassword is routine (owner ruling 2026-11-29, #1550):
	// the confirmed command below posts on a session whose sign-in proof is a
	// day old.
	settingsExec(t, h, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day'`)
	key := "clear-restrictions-key-0001"
	first := settingsSend(router, token, csrf, body, key)
	if first.Code != 202 {
		t.Fatalf("confirmed = %d %s", first.Code, first.Body.String())
	}
	if replay := settingsSend(router, token, csrf, body, key); replay.Code != 202 || replay.Body.String() != first.Body.String() {
		t.Fatalf("replay = %d %s", replay.Code, replay.Body.String())
	}
	assertSettingsEffects(t, h, 1)
	var receipt map[string]any
	if err := json.Unmarshal(first.Body.Bytes(), &receipt); err != nil || receipt["command"] != "ClearRestrictionsPassword" || receipt["item"] != nil {
		t.Fatalf("receipt=%s", first.Body.String())
	}
	var raw, auditData []byte
	var actor any
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT c.raw_payload,a.data,a.actor_user_id FROM mdm_commands c JOIN audit_events a ON a.data->>'commandUuid'=c.command_uuid WHERE c.command_uuid=$1 AND c.request_type='ClearRestrictionsPassword'`, receipt["commandUuid"]).Scan(&raw, &auditData, &actor); err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := plist.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	if fields := wire["Command"].(map[string]any); len(fields) != 1 || fields["RequestType"] != "ClearRestrictionsPassword" {
		t.Fatalf("wire=%v", wire)
	}
	var facts map[string]any
	if err := json.Unmarshal(auditData, &facts); err != nil || len(facts) != 4 || facts["command"] != "ClearRestrictionsPassword" || facts["item"] != nil || actor == nil {
		t.Fatalf("audit=%s actor=%v", auditData, actor)
	}
	// A Shared iPad is refused by Apple's schema for this command.
	settingsExec(t, h, `UPDATE mdm_devices SET model_family='iPad',shared_ipad=true`)
	if response := settingsSend(router, token, csrf, body, "clear-shared-"+uuid.NewString()); response.Code != 400 {
		t.Fatalf("Shared iPad admitted: %d %s", response.Code, response.Body.String())
	}
	assertSettingsEffects(t, h, 1)
}

// The enrolment read lists each Settings action with the producer's own
// verdict, so the console offers what the route would admit, and nothing when
// the route is not composed.
func TestMDMSettingsCommandsEnrolmentReadAvailability(t *testing.T) {
	t.Parallel()
	_, _, _, h := settingsCommandsRouter(t)
	ctx := t.Context()
	var sessionID, userID string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id::text,user_id::text FROM sessions`).Scan(&sessionID, &userID); err != nil {
		t.Fatal(err)
	}
	session := auth.Session{ID: sessionID, UserID: userID, Scope: auth.GeneralSession}
	enrolment := func(composed bool) (deviceread.EnrolmentDetail, error) {
		t.Helper()
		service, err := deviceread.NewService(h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
		if err != nil {
			t.Fatal(err)
		}
		service.WithEnrolmentRuntime(true, true).WithSettingsCommandsRuntime(composed)
		return service.Enrolment(ctx, session, settingsTestEnrolment)
	}
	read := func(composed bool) *deviceread.EnrolmentSettingsCommands {
		t.Helper()
		detail, err := enrolment(composed)
		if err != nil {
			t.Fatal(err)
		}
		return detail.SettingsCommands
	}
	reasons := func() map[string]string {
		t.Helper()
		result := read(true)
		if result == nil {
			t.Fatal("composed runtime hid the Settings actions")
		}
		got := map[string]string{}
		for _, action := range result.Actions {
			reason := ""
			if action.Reason != nil {
				reason = *action.Reason
			}
			if action.Available != (reason == "") {
				t.Fatalf("inconsistent action %+v", action)
			}
			got[action.Action] = reason
		}
		if len(got) != 8 || len(result.Actions) != 8 {
			t.Fatalf("actions=%+v", result.Actions)
		}
		return got
	}
	if read(false) != nil {
		t.Fatal("Settings actions listed while the route is not composed")
	}
	const supervision, rights = "Requires a supervised iPhone or iPad.", "Issued access rights do not permit this action."
	want := map[string]string{"device-name": supervision, "time-zone": supervision, "wallpaper": supervision, "clear-restrictions-password": supervision, "bluetooth": supervision, "data-roaming": "", "personal-hotspot": "", "refresh-cellular-plans": ""}
	if got := reasons(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("unsupervised reasons=%v want %v", got, want)
	}
	settingsExec(t, h, `UPDATE mdm_enrolments SET supervised=true`)
	for name := range want {
		want[name] = ""
	}
	if got := reasons(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("supervised reasons=%v want %v", got, want)
	}
	// Roaming and hotspot need the network right as well as AllowSettings.
	settingsExec(t, h, `UPDATE mdm_issued_access_rights SET rights_mask=8191-32`)
	want["data-roaming"], want["personal-hotspot"] = rights, rights
	if got := reasons(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("without network right=%v want %v", got, want)
	}
	// Settings commands are routine (#1550): a day-old proof keeps them
	// available; an ended identity ends the whole read.
	settingsExec(t, h, `UPDATE mdm_issued_access_rights SET rights_mask=8191; UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day'`)
	for name := range want {
		want[name] = ""
	}
	if got := reasons(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("day-old proof=%v want %v", got, want)
	}
	settingsExec(t, h, `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp()`)
	if detail, err := enrolment(true); !errors.Is(err, deviceread.ErrForbidden) || detail.SettingsCommands != nil {
		t.Fatalf("ended identity still reads Settings actions: err=%v actions=%+v", err, detail.SettingsCommands)
	}
	// An Admin is offered routine Settings items on an iPhone (#1668); a role
	// without the capability is offered none.
	settingsExec(t, h, `UPDATE oidc_identities SET state='active',disabled_at=NULL; UPDATE sessions SET fresh_at=clock_timestamp(); UPDATE access_assignments SET role='auditor'`)
	if read(true) != nil {
		t.Fatal("Settings actions listed for an Auditor")
	}
}

func TestMDMSettingsCommandsEnrolmentAuthorityParity(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := settingsCommandsRouter(t)
	ctx := t.Context()
	var session, user, identity uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id,user_id,oidc_identity_id FROM sessions`).Scan(&session, &user, &identity); err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	reader, err := deviceread.NewService(h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	reader.WithEnrolmentRuntime(true, true).WithSettingsCommandsRuntime(true)
	actor := auth.Session{ID: session.String(), UserID: user.String(), Scope: auth.GeneralSession}
	for _, tc := range []struct {
		name       string
		change     func()
		wantPost   int
		wantDenied bool
	}{
		{name: "fresh Owner", wantPost: http.StatusAccepted},
		// Routine since #1550: a day-old proof still posts.
		{"day-old proof", func() { exec(`UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day'`) }, http.StatusAccepted, false},
		{"unproved session", func() { exec(`UPDATE sessions SET oidc_identity_id=NULL`) }, http.StatusUnauthorized, true},
		{"ended identity", func() { exec(`UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp()`) }, http.StatusUnauthorized, true},
		{"disabled connection", func() { exec(`UPDATE oidc_connections SET state='disabled',disabled_at=clock_timestamp()`) }, http.StatusUnauthorized, true},
		{"idle expiry", func() { exec(`UPDATE sessions SET idle_expires_at=clock_timestamp()-interval '1 minute'`) }, http.StatusUnauthorized, true},
		{"both expiries elapsed", func() {
			exec(`UPDATE sessions SET idle_expires_at=statement_timestamp()-interval '1 minute',absolute_expires_at=statement_timestamp()-interval '1 minute'`)
		}, http.StatusUnauthorized, true},
		{"disabled user", func() { exec(`UPDATE users SET state='disabled',disabled_at=clock_timestamp()`) }, http.StatusUnauthorized, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec(`UPDATE sessions SET oidc_identity_id=$1,fresh_at=clock_timestamp(),idle_expires_at=clock_timestamp()+interval '1 hour',absolute_expires_at=clock_timestamp()+interval '2 hours'`, identity)
			exec(`UPDATE users SET state='active',disabled_at=NULL; UPDATE oidc_identities SET state='active',disabled_at=NULL; UPDATE oidc_connections SET state='active',disabled_at=NULL`)
			if tc.change != nil {
				tc.change()
			}
			// Compare the mutation predicate itself too: expired and disabled
			// sessions normally stop at the POST's browser preamble.
			authority := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
				now, err := store.DatabaseNow(ctx, tx)
				if err != nil {
					return err
				}
				return auth.RequireNativeOwnerSession(ctx, tx, user, session, now)
			})
			allowed := tc.wantPost == http.StatusAccepted
			if allowed && authority != nil || !allowed && !errors.Is(authority, auth.ErrSessionUnavailable) {
				t.Fatalf("mutation predicate disagrees with expected admission=%t: %v", allowed, authority)
			}
			detail, err := reader.Enrolment(ctx, actor, settingsTestEnrolment)
			response := settingsSend(router, token, csrf, settingsTestBody, uuid.NewString())
			if response.Code != tc.wantPost {
				t.Errorf("POST got %d want %d: %s", response.Code, tc.wantPost, response.Body.String())
			}
			if tc.wantDenied {
				if !errors.Is(err, deviceread.ErrForbidden) || detail.SettingsCommands != nil {
					t.Fatalf("dead session still reads Settings actions: err=%v actions=%+v", err, detail.SettingsCommands)
				}
				return
			}
			if err != nil || detail.SettingsCommands == nil {
				t.Fatalf("active Owner must see the Settings action verdict: %v", err)
			}
			for _, action := range detail.SettingsCommands.Actions {
				if action.Action == "data-roaming" {
					if action.Available != allowed {
						t.Errorf("data-roaming availability=%t disagrees with expected POST %d", action.Available, tc.wantPost)
					}
					return
				}
			}
			t.Fatal("data-roaming action absent")
		})
	}
	// Two posts are accepted: the fresh and the day-old proof.
	assertSettingsEffects(t, h, 2)
}

func TestAccessGroupIPadName(t *testing.T) {
	router, token, csrf, h := settingsCommandsRouter(t)
	ctx := t.Context()
	_, actor, _ := settingsNamedService(ctx, t, h)
	settingsExec(t, h, `UPDATE mdm_enrolments SET supervised=true; UPDATE mdm_devices SET model_family='iPad'; UPDATE access_assignments SET role='operator'`)
	owner := uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner); err != nil {
		t.Fatal(err)
	}
	group := testdb.EnrolmentAccessGroup(t, h, owner, actor.UserID, settingsTestEnrolment)
	reader, err := deviceread.NewService(h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	reader.WithEnrolmentRuntime(true, true).WithSettingsCommandsRuntime(true)
	rename := func(name string) int {
		return settingsSend(router, token, csrf, `{"command":"Settings","item":"DeviceName","deviceName":"`+name+`"}`, uuid.NewString()).Code
	}
	if code := rename("Initial"); code != 202 {
		t.Fatalf("unprotected name: %d", code)
	}
	testdb.SetAccessRule(t, h, owner, group, `{"predicate":{"fact":"device_name","op":"equals","value":"Office"}}`)
	for _, name := range []string{"Office", "Remote"} {
		if code := rename(name); code != 403 {
			t.Errorf("limited rename %s: %d", name, code)
		}
	}
	detail, err := reader.Enrolment(ctx, actor, settingsTestEnrolment)
	if err != nil || detail.SettingsCommands == nil {
		t.Fatalf("settings actions: %v", err)
	}
	found := false
	for _, action := range detail.SettingsCommands.Actions {
		if action.Action == "device-name" {
			found = true
			if action.Available || action.Reason == nil || !strings.Contains(*action.Reason, "fleet-wide access") {
				t.Errorf("name action: %+v", action)
			}
		}
	}
	if !found {
		t.Error("missing name action")
	}
	if code := settingsSend(router, token, csrf, settingsTestBody, uuid.NewString()).Code; code != 202 {
		t.Errorf("unrelated item: %d", code)
	}
	settingsExec(t, h, `DELETE FROM access_assignment_groups; UPDATE access_assignments SET limited=false,set_by_user_id=NULL,set_at=NULL`)
	if code := rename("Office"); code != 202 {
		t.Errorf("fleet-wide rename: %d", code)
	}
}

func TestAccessGroupIPadLeaseOrder(t *testing.T) {
	_, _, _, h := settingsCommandsRouter(t)
	service, actor, _ := settingsNamedService(t.Context(), t, h)
	settingsExec(t, h, `UPDATE mdm_enrolments SET supervised=true; UPDATE mdm_devices SET model_family='iPad'`)
	err := testdb.BehindGroupWriter(t, h, func(tx pgx.Tx) {
		var locked bool
		if err := tx.QueryRow(t.Context(), `SELECT pg_try_advisory_xact_lock(hashtextextended('brewmdm.mdm-device-channel/v1:settings-device',0))`).Scan(&locked); err != nil || locked {
			t.Fatalf("rename must own the channel before waiting for group lease: %v", err)
		}
	}, func(ctx context.Context) error {
		_, err := service.Enqueue(ctx, actor, uuid.MustParse(settingsTestEnrolment), settings.Request{Command: settings.CommandSettings, Item: settings.ItemDeviceName, DeviceName: "Office"}, uuid.NewString())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}
