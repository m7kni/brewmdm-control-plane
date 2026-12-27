package httpapi

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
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
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "test", Ready: mdmProfileOpenAPIReadiness{},
		MDMSettingsCommands: &MDMSettingsCommandsRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: settings.NewService(h.ApplicationPool(), audit.NewPostgresAppender()), ExpectedOrigin: ownerEnrollmentTestOrigin},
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
