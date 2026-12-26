package mdmcommandsuite

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

const settingsTestEnrolment = "33333333-3333-4333-8333-333333333333"

const settingsTestBody = `{"command":"Settings","item":"DataRoaming","enabled":false}`

// This fixture uses the entire canonical catalogue, real credentials/session,
// browser admission, sealed audit appender and application-role PostgreSQL.
func settingsCommandsRouter(t *testing.T) (http.Handler, []byte, []byte, *testdb.Harness) {
	t.Helper()
	h := startLedgerSchemaHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	actor, session := uuid.New(), uuid.New()
	token, csrf := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x32}, 32)
	td, cd := profileRemovalHTTPDigest("brewmdm.session-token/v1", token), profileRemovalHTTPDigest("brewmdm.session-csrf/v1", csrf)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{actor}},
		{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, []any{session, actor, td[:], cd[:]}},
		{`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family) VALUES('settings-device','iOS','26.0','ios','iPhone')`, nil},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,'settings-device','settings-device','device','com.apple.mgmt.test','magic','aa',true,1)`, []any{settingsTestEnrolment}},
		{`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, []any{settingsTestEnrolment}},
	} {
		if _, err := h.ApplicationPool().Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), session)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test", Ready: mdmProfileOpenAPIReadiness{},
		MDMSettingsCommands: &httpapi.MDMSettingsCommandsRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: settings.NewService(h.ApplicationPool(), audit.NewPostgresAppender()), ExpectedOrigin: ownerEnrollmentTestOrigin},
	})
	if err != nil {
		t.Fatal(err)
	}
	return router, token, csrf, h
}

func settingsCommandRequest(token, csrf []byte, body, key string) *http.Request {
	r := remoteOperationRequest(token, csrf, body, key)
	r.URL.Path = "/api/v1/mdm/enrolments/" + settingsTestEnrolment + "/settings-commands"
	return r
}

func settingsSend(router http.Handler, token, csrf []byte, body, key string) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	router.ServeHTTP(response, settingsCommandRequest(token, csrf, body, key))
	return response
}

func assertSettingsEffects(t *testing.T, h *testdb.Harness, want int) {
	t.Helper()
	assertSettingsEffectsWithOutboxBaseline(t, h, want, 0)
}

func assertSettingsEffectsWithOutboxBaseline(t *testing.T, h *testdb.Harness, want, outboxBaseline int) {
	t.Helper()
	var a, b, c, d, e int
	err := h.ApplicationPool().QueryRow(t.Context(), `SELECT (SELECT count(*) FROM mdm_commands),(SELECT count(*) FROM mdm_enrolment_queue),(SELECT count(*) FROM audit_events WHERE event_type='mdm.settings-command.requested'),(SELECT count(*) FROM outbox_events WHERE topic='audit.event-recorded'),(SELECT count(*) FROM mdm_settings_command_receipts)`).Scan(&a, &b, &c, &d, &e)
	if err != nil || a != want || b != want || c != want || d-outboxBaseline != want || e != want {
		t.Fatalf("five effects=(%d,%d,%d,%d,%d) want=%d err=%v", a, b, c, d-outboxBaseline, e, want, err)
	}
}

func TestMDMSettingsCommandsPublicEnqueue(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := settingsCommandsRouter(t)
	count := 0
	for _, item := range []string{"DataRoaming", "PersonalHotspot"} {
		for _, enabled := range []bool{false, true} {
			body := fmt.Sprintf(`{"command":"Settings","item":%q,"enabled":%t}`, item, enabled)
			response := settingsSend(router, token, csrf, body, "settings-public-"+uuid.NewString())
			if response.Code != 202 || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Settings enqueue = %d %s", response.Code, response.Body.String())
			}
			var receipt settings.Receipt
			if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil || receipt.Item == nil || *receipt.Item != item || receipt.Command != "Settings" || receipt.State != "queued" {
				t.Fatalf("receipt=%s err=%v", response.Body.String(), err)
			}
			var raw, auditData, outbox, stored []byte
			err := h.ApplicationPool().QueryRow(t.Context(), `SELECT c.raw_payload,a.data,o.payload,r.response_json FROM mdm_commands c JOIN audit_events a ON a.data->>'commandUuid'=c.command_uuid JOIN outbox_events o ON o.payload->>'auditEventId'=a.id::text JOIN mdm_settings_command_receipts r ON convert_from(r.response_json,'UTF8')::jsonb->>'commandUuid'=c.command_uuid WHERE c.command_uuid=$1`, receipt.CommandUUID.String()).Scan(&raw, &auditData, &outbox, &stored)
			if err != nil {
				t.Fatal(err)
			}
			var wire map[string]any
			if err = plist.Unmarshal(raw, &wire); err != nil {
				t.Fatal(err)
			}
			fields, ok := wire["Command"].(map[string]any)
			if !ok || len(wire) != 2 || len(fields) != 2 || fields["RequestType"] != "Settings" || wire["CommandUUID"] != receipt.CommandUUID.String() {
				t.Fatalf("wire=%v", wire)
			}
			items, ok := fields["Settings"].([]any)
			if !ok || len(items) != 1 {
				t.Fatalf("items=%#v", fields["Settings"])
			}
			selected, ok := items[0].(map[string]any)
			if !ok || len(selected) != 2 || selected["Item"] != item || selected["Enabled"] != enabled {
				t.Fatalf("direct boolean item=%v", items)
			}
			var facts, payload, storedObject map[string]any
			if err = json.Unmarshal(auditData, &facts); err != nil {
				t.Fatal(err)
			}
			if err = json.Unmarshal(outbox, &payload); err != nil {
				t.Fatal(err)
			}
			if err = json.Unmarshal(stored, &storedObject); err != nil {
				t.Fatal(err)
			}
			if len(facts) != 4 || facts["schemaVersion"] != float64(1) || facts["commandUuid"] != receipt.CommandUUID.String() || facts["command"] != "Settings" || facts["item"] != item || len(payload) != 1 || payload["auditEventId"] == nil || len(storedObject) != 6 || storedObject["enabled"] != nil {
				t.Fatalf("closed facts=%v outbox=%v receipt=%v", facts, payload, storedObject)
			}
			count++
			assertSettingsEffects(t, h, count)
		}
	}
}

func TestMDMSettingsCommandsDenialsAndReplay(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := settingsCommandsRouter(t)
	send := func(body, key string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := settingsSend(router, token, csrf, body, key)
		if r.Code != want {
			t.Fatalf("want=%d got=%d %s", want, r.Code, r.Body.String())
		}
		return r
	}
	for _, body := range []string{
		`{"command":"Settings","item":"DataRoaming"}`, `{"command":"Settings","item":"DataRoaming","enabled":null}`, `{"command":"Settings","item":"DataRoaming","enabled":"false"}`, `{"command":"Settings","item":"DataRoaming","enabled":0}`, `{"command":"Settings","item":"DataRoaming","enabled":false,"enabled":true}`, `{"command":"Settings","item":"DataRoaming","enabled":false,"value":true}`, `{"command":"Settings","item":"SoftwareUpdateSettings","enabled":true}`, `{"command":"Settings","item":"Wallpaper","enabled":true}`, `{"command":"RefreshCellularPlans","item":"DataRoaming","enabled":true}`, `{"command":"ClearRestrictionsPassword","item":"DataRoaming","enabled":true}`, `[]`,
	} {
		send(body, "invalid-"+uuid.NewString(), 400)
	}
	for _, tc := range []struct {
		sql, restore string
		want         int
	}{
		{`UPDATE mdm_issued_access_rights SET rights_mask=8191-2048`, `UPDATE mdm_issued_access_rights SET rights_mask=8191`, 400},
		{`UPDATE mdm_issued_access_rights SET rights_mask=8191-32`, `UPDATE mdm_issued_access_rights SET rights_mask=8191`, 400},
		{`UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device'`, `UPDATE mdm_enrolments SET enrolment_type='device'`, 400},
		{`INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES('settings-user','settings-device'); UPDATE mdm_enrolments SET enrolment_type='user-enrollment',user_channel_id='settings-user',normalised_id='settings-device:settings-user'`, `UPDATE mdm_enrolments SET enrolment_type='device',user_channel_id=NULL,normalised_id='settings-device'`, 400},
		{`UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL`, `UPDATE mdm_enrolments SET enabled=true,token_update_tally=1,topic='com.apple.mgmt.test',push_magic='magic',token_hex='aa'`, 409},
		{`UPDATE mdm_enrolments SET checked_out=true`, `UPDATE mdm_enrolments SET checked_out=false`, 409},
		{`UPDATE mdm_devices SET os_version=NULL`, `UPDATE mdm_devices SET os_version='26.0'`, 400},
		{`UPDATE mdm_devices SET platform='macos',model_family='Mac',operating_system='macOS'`, `UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS'`, 400},
		{`DELETE FROM mdm_issued_access_rights`, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES('` + settingsTestEnrolment + `',8191)`, 409},
	} {
		if _, err := h.MigrationPool().Exec(t.Context(), tc.sql); err != nil {
			t.Fatal(err)
		}
		// Both items independently require each issued right.
		for _, item := range []string{"DataRoaming", "PersonalHotspot"} {
			send(fmt.Sprintf(`{"command":"Settings","item":%q,"enabled":false}`, item), "denial-"+uuid.NewString(), tc.want)
		}
		assertSettingsEffects(t, h, 0)
		if _, err := h.MigrationPool().Exec(t.Context(), tc.restore); err != nil {
			t.Fatal(err)
		}
	}
	key := "settings-replay-key-0001"
	first := send(settingsTestBody, key, 202)
	replay := send(settingsTestBody, key, 202)
	if first.Body.String() != replay.Body.String() {
		t.Fatal("replay not byte equal")
	}
	send(`{"command":"Settings","item":"DataRoaming","enabled":true}`, key, 409)
	send(`{"command":"Settings","item":"PersonalHotspot","enabled":false}`, key, 409)
	assertSettingsEffects(t, h, 1)
	if _, err := h.MigrationPool().Exec(t.Context(), `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family) VALUES('settings-other','iOS','26.0','ios','iPhone'); INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES('44444444-4444-4444-8444-444444444444','settings-other','settings-other','device','com.apple.mgmt.test','magic','aa',true,1); INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES('44444444-4444-4444-8444-444444444444',8191)`); err != nil {
		t.Fatal(err)
	}
	other := settingsCommandRequest(token, csrf, settingsTestBody, key)
	other.URL.Path = "/api/v1/mdm/enrolments/44444444-4444-4444-8444-444444444444/settings-commands"
	otherResponse := httptest.NewRecorder()
	router.ServeHTTP(otherResponse, other)
	if otherResponse.Code != 409 {
		t.Fatalf("changed enrolment replay=%d %s", otherResponse.Code, otherResponse.Body.String())
	}
	assertSettingsEffects(t, h, 1)
	for _, sql := range []string{`UPDATE mdm_issued_access_rights SET rights_mask=32`, `UPDATE mdm_issued_access_rights SET rights_mask=8191; UPDATE mdm_enrolments SET checked_out=true`} {
		if _, err := h.MigrationPool().Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
		want := 400
		if sql != `UPDATE mdm_issued_access_rights SET rights_mask=32` {
			want = 409
		}
		send(settingsTestBody, key, want)
	}
	if _, err := h.MigrationPool().Exec(t.Context(), `UPDATE mdm_enrolments SET checked_out=false`); err != nil {
		t.Fatal(err)
	}
	// A session no provider proves, or whose user is disabled, is refused before
	// the service; a role without the capability is refused by it.
	for _, tc := range []struct {
		sql  string
		want int
	}{
		{`UPDATE sessions SET oidc_identity_id=NULL`, 401},
		{`UPDATE sessions SET oidc_identity_id=(SELECT id FROM oidc_identities LIMIT 1),fresh_at=clock_timestamp()-interval '1 day'; UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp()`, 401},
		{`UPDATE oidc_identities SET state='active',disabled_at=NULL; UPDATE sessions SET fresh_at=clock_timestamp(); UPDATE oidc_connections SET state='disabled',disabled_at=clock_timestamp()`, 401},
		{`UPDATE oidc_connections SET state='active',disabled_at=NULL; UPDATE users SET state='disabled',disabled_at=clock_timestamp()`, 401},
		{`UPDATE users SET state='active',disabled_at=NULL; UPDATE access_assignments SET role='auditor'`, 403},
	} {
		if _, err := h.MigrationPool().Exec(t.Context(), tc.sql); err != nil {
			t.Fatal(err)
		}
		send(settingsTestBody, key, tc.want)
		send(settingsTestBody, "authority-"+uuid.NewString(), tc.want)
	}
	assertSettingsEffects(t, h, 1)
}

func TestMDMSettingsCommandsRollbackAllFive(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := settingsCommandsRouter(t)
	for _, tc := range []struct{ name, table, condition string }{{"audit", "audit_events", `NEW.event_type='mdm.settings-command.requested'`}, {"receipt", "mdm_settings_command_receipts", "true"}} {
		t.Run(tc.name, func(t *testing.T) {
			sql := fmt.Sprintf(`CREATE SEQUENCE settings_%[1]s_attempt; GRANT USAGE,SELECT ON SEQUENCE settings_%[1]s_attempt TO brewmdm_app; CREATE FUNCTION reject_settings_%[1]s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF %[3]s THEN PERFORM nextval('settings_%[1]s_attempt'); RAISE EXCEPTION 'fixture refusal'; END IF; RETURN NEW; END $$; CREATE TRIGGER reject_settings_%[1]s BEFORE INSERT ON %[2]s FOR EACH ROW EXECUTE FUNCTION reject_settings_%[1]s()`, tc.name, tc.table, tc.condition)
			if _, err := h.MigrationPool().Exec(t.Context(), sql); err != nil {
				t.Fatal(err)
			}
			key := "rollback-" + tc.name + "-key-0001"
			response := settingsSend(router, token, csrf, settingsTestBody, key)
			if response.Code != 503 {
				t.Fatalf("rollback=%d %s", response.Code, response.Body.String())
			}
			var reached bool
			if err := h.ApplicationPool().QueryRow(t.Context(), "SELECT is_called FROM settings_"+tc.name+"_attempt").Scan(&reached); err != nil || !reached {
				t.Fatalf("failure point reached=%v err=%v", reached, err)
			}
			assertSettingsEffects(t, h, 0)
			if _, err := h.MigrationPool().Exec(t.Context(), "DROP TRIGGER reject_settings_"+tc.name+" ON "+tc.table); err != nil {
				t.Fatal(err)
			}
		})
	}
	response := settingsSend(router, token, csrf, settingsTestBody, "rollback-receipt-key-0001")
	if response.Code != 202 {
		t.Fatalf("retry=%d %s", response.Code, response.Body.String())
	}
	assertSettingsEffects(t, h, 1)
	tx, err := h.ApplicationPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	_, err = tx.Exec(t.Context(), `UPDATE mdm_settings_command_receipts SET response_json=response_json`)
	var pgerr *pgconn.PgError
	if !errors.As(err, &pgerr) || pgerr.Code != "42501" {
		t.Fatalf("receipt mutable: %v", err)
	}
}
