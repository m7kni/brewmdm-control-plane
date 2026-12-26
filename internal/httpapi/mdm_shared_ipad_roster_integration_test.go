package httpapi

import (
	"bytes"
	"encoding/json"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

func TestMDMEnrolmentSharedIPadRosterFleetRead(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startMDMDeclarationSyncHarness(t)
	pool := h.ApplicationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	actor, session := uuid.New(), uuid.New()
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{0x41}, 32))
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x42}, 32))
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'auditor',false FROM person`, actor)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,now(),now(),now()+interval '1 hour',now()+interval '1 hour')`, session, actor, token[:], csrf[:])
	testdb.SignIn(ctx, t, pool, session)
	ipad, sibling, mac := uuid.New(), uuid.New(), uuid.New()
	const ipadChannel, macChannel, userChannel = "fixture-shared-ipad", "fixture-mac", "fixture-user-channel"
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,'ios','iPad','iOS','26.1'),($2,'macos','Mac','macOS','26.1')`, ipadChannel, macChannel)
	exec(`SELECT record_mdm_shared_ipad_mode($1,true)`, ipadChannel)
	exec(`INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES($1,$2)`, userChannel, ipadChannel)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally)
 VALUES($1,$4,$4,NULL,'device',true,true,'fixture-topic','fixture-magic','aa',1),
       ($2,$4||':'||$6,$4,$6,'shared-ipad',true,true,'fixture-topic','fixture-magic','aa',1),
       ($3,$5,$5,NULL,'device',true,true,'fixture-topic','fixture-magic','aa',1)`, ipad, sibling, mac, ipadChannel, macChannel, userChannel)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191),($2,8191)`, ipad, mac)

	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, limits.PageItems)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountMDMDeviceRoutes(router, MDMDeviceRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: "https://console.example.test", ResponseBytes: limits.ResponseBytes, Limits: limits}); err != nil {
		t.Fatal(err)
	}
	get := func(id uuid.UUID) map[string]json.RawMessage {
		t.Helper()
		response := httptest.NewRecorder()
		router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, "/api/v1/mdm/enrolments/"+id.String()))
		var detail map[string]json.RawMessage
		if err := json.Unmarshal(response.Body.Bytes(), &detail); response.Code != http.StatusOK || err != nil {
			t.Fatalf("FleetRead detail: status %d, body %s, decode %v", response.Code, response.Body, err)
		}
		return detail
	}
	assertRoster := func(wantAt *time.Time, wantUsers string) {
		t.Helper()
		detail := get(ipad)
		var roster struct {
			ObservedAt *time.Time      `json:"observedAt"`
			Users      json.RawMessage `json:"users"`
		}
		var answers map[string]*time.Time
		if err := json.Unmarshal(detail["sharedIpadRoster"], &roster); err != nil {
			t.Fatalf("Shared iPad roster missing or unreadable: %v", err)
		}
		if err := json.Unmarshal(detail["inventoryAnswers"], &answers); err != nil {
			t.Fatal(err)
		}
		if answer, eligible := answers["UserList"]; !eligible || !reflect.DeepEqual(answer, wantAt) || !reflect.DeepEqual(roster.ObservedAt, wantAt) {
			t.Fatalf("roster observation=%v inventory answer=%v, want %v", roster.ObservedAt, answer, wantAt)
		}
		var got, want any
		if err := json.Unmarshal(roster.Users, &got); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(wantUsers), &want); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("roster users=%s, want %s", roster.Users, wantUsers)
		}
	}

	queue := command.NewPostgresQueue(pool)
	enqueue := func(id uuid.UUID, deliver bool) string {
		t.Helper()
		commandUUID := uuid.NewString()
		raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": "UserList"}})
		if err != nil {
			t.Fatal(err)
		}
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: id, UUID: commandUUID, RequestType: "UserList", Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if deliver {
			reply, err := queue.ReportAndNext(ctx, id, command.Result{Status: "Idle"})
			if err != nil || reply.Command == nil || reply.Command.UUID != commandUUID {
				t.Fatalf("deliver fixture UserList: %+v, %v", reply, err)
			}
		}
		return commandUUID
	}
	report := func(id uuid.UUID, commandUUID, status string, users any) time.Time {
		t.Helper()
		payload := map[string]any{"CommandUUID": commandUUID, "Status": status}
		if users != nil {
			payload["Users"] = users
		}
		raw, err := plist.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := queue.ReportAndNext(ctx, id, command.Result{CommandUUID: commandUUID, Status: status, Raw: raw}); err != nil {
			t.Fatal(err)
		}
		var at time.Time
		if err := pool.QueryRow(ctx, `SELECT r.received_at FROM mdm_command_results r JOIN mdm_commands c ON c.id=r.command_id WHERE r.enrolment_id=$1 AND c.command_uuid=$2`, id, commandUUID).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at.UTC()
	}

	assertRoster(nil, `null`)
	initial := enqueue(ipad, true)
	assertRoster(nil, `null`)
	seen := report(ipad, initial, "Acknowledged", []any{
		map[string]any{"UserName": "fixture-resident", "IsLoggedIn": false, "HasDataToSync": true, "DataQuota": uint64(9007199254740993), "DataUsed": 0, "FullName": "not-an-ipad-field", "UnrecognisedField": "not-public"},
		map[string]any{"UserName": "fixture-other-resident"},
	})
	const residents = `[{"userName":"fixture-resident","isLoggedIn":false,"hasDataToSync":true,"dataQuotaBytes":"9007199254740993","dataUsedBytes":"0"},{"userName":"fixture-other-resident"}]`
	assertRoster(&seen, residents)

	emptyUsers := []any{}
	queuedOnly := enqueue(ipad, false)
	assertRoster(&seen, residents)
	report(ipad, queuedOnly, "Acknowledged", emptyUsers)
	assertRoster(&seen, residents)
	deferred := enqueue(ipad, true)
	report(ipad, deferred, "NotNow", nil)
	report(ipad, deferred, "Acknowledged", emptyUsers)
	assertRoster(&seen, residents)
	report(ipad, enqueue(ipad, true), "Error", emptyUsers)
	assertRoster(&seen, residents)
	for _, malformed := range []any{nil, "not-an-array", []any{map[string]any{"IsLoggedIn": true}}, []any{map[string]any{"UserName": "fixture-replacement", "DataUsed": "not-bytes"}}} {
		report(ipad, enqueue(ipad, true), "Acknowledged", malformed)
		assertRoster(&seen, residents)
	}
	report(sibling, enqueue(sibling, true), "Acknowledged", emptyUsers)
	assertRoster(&seen, residents)

	emptyCommand := enqueue(ipad, true)
	emptyAt := report(ipad, emptyCommand, "Acknowledged", emptyUsers)
	assertRoster(&emptyAt, `[]`)
	report(ipad, emptyCommand, "Acknowledged", []any{map[string]any{"UserName": "fixture-replay"}})
	assertRoster(&emptyAt, `[]`)

	macAt := report(mac, enqueue(mac, true), "Acknowledged", emptyUsers)
	macDetail := get(mac)
	var macAnswers map[string]*time.Time
	if err := json.Unmarshal(macDetail["inventoryAnswers"], &macAnswers); err != nil || !reflect.DeepEqual(macAnswers["UserList"], &macAt) || macDetail["sharedIpadRoster"] != nil {
		t.Fatalf("Mac UserList changed or gained a Shared iPad roster: %v, %v", macAnswers["UserList"], err)
	}
	// Ordinary Authenticate removes the old queue but not the inventory facts.
	exec(`DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, ipad)
	assertRoster(nil, `null`)
}
