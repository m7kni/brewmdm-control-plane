package mdmcommandsuite

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/lostmode"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

// Payload keys come from Apple's device.lostmode.{enable,disable,playsound}
// and device.location command schemas in the pinned revision. Every fixture is
// local: no endpoint, APNs or Apple service is contacted.
const (
	lostModeEnrolment = "44444444-4444-4444-8444-444444444444"
	lostModeMessage   = "lost-mode-message-value-not-audit"
	lostModePhone     = "lost-mode-phone-value-not-audit"
	lostModeFootnote  = "lost-mode-footnote-value-not-audit"
)

type lostModeFixture struct {
	h            *testdb.Harness
	router       http.Handler
	token, csrf  []byte
	user, device string
}

func newLostModeFixture(t *testing.T, role string) lostModeFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startMDMDeclarationSyncHarness(t)
	f := lostModeFixture{h: h, token: bytes.Repeat([]byte{0x51}, 32), csrf: bytes.Repeat([]byte{0x52}, 32), user: uuid.NewString(), device: "lost-mode-device"}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	session := uuid.New()
	tokenDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", f.token)
	csrfDigest := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", f.csrf)
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, f.user, role)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, session, f.user, tokenDigest[:], csrfDigest[:])
	testdb.SignIn(ctx, t, h.MigrationPool(), session)
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,'ios','iPhone','iOS','26.1')`, f.device)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.apple.mgmt.test','magic','aa',1)`, lostModeEnrolment, f.device)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, lostModeEnrolment)
	router := chi.NewRouter()
	if err := httpapi.MountMDMLostModeRoutes(router, httpapi.MDMLostModeRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: lostmode.NewService(h.ApplicationPool(), audit.NewPostgresAppender()), ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	f.router = router
	return f
}

func (f lostModeFixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.h.MigrationPool().Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

func (f lostModeFixture) post(t *testing.T, body, key string) *httptest.ResponseRecorder {
	t.Helper()
	request := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/mdm/enrolments/"+lostModeEnrolment+"/lost-mode", bytes.NewBufferString(body), f.token, f.csrf)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", key)
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response
}

func (f lostModeFixture) location(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	request := ownerLogRequestWithCredentials(http.MethodGet, "/api/v1/mdm/enrolments/"+lostModeEnrolment+"/location", nil, f.token, f.csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response
}

func (f lostModeFixture) counts(t *testing.T) (commands, audits int) {
	t.Helper()
	if err := f.h.ApplicationPool().QueryRow(context.Background(), `SELECT (SELECT count(*) FROM mdm_commands),(SELECT count(*) FROM audit_events WHERE event_type='mdm.lost-mode.requested')`).Scan(&commands, &audits); err != nil {
		t.Fatal(err)
	}
	return commands, audits
}

const lostModeEnableBody = `{"command":"EnableLostMode","message":"` + lostModeMessage + `","phoneNumber":"` + lostModePhone + `","footnote":"` + lostModeFootnote + `"}`

func TestMDMLostModeGatingRefusesIneligibleTargets(t *testing.T) {
	t.Parallel()
	f := newLostModeFixture(t, "owner")
	for _, tc := range []struct{ name, sql string }{
		{"unsupervised iPhone", `UPDATE mdm_enrolments SET supervised=false`},
		{"unknown supervision", `UPDATE mdm_enrolments SET supervised=NULL`},
		{"User Enrollment", `UPDATE mdm_enrolments SET supervised=true,enrolment_type='user-enrollment-device'`},
		{"macOS", `UPDATE mdm_enrolments SET enrolment_type='device'; UPDATE mdm_devices SET platform='macos',model_family='Mac',operating_system='macOS',os_version='26.1'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.exec(t, tc.sql)
			for _, body := range []string{lostModeEnableBody, `{"command":"PlayLostModeSound"}`, `{"command":"DeviceLocation"}`, `{"command":"DisableLostMode"}`} {
				if response := f.post(t, body, "gating-"+uuid.NewString()); response.Code != http.StatusBadRequest {
					t.Fatalf("%s %s = %d %s; want 400", tc.name, body, response.Code, response.Body)
				}
			}
			if response := f.location(t); response.Code != http.StatusBadRequest {
				t.Fatalf("%s location = %d %s; want 400", tc.name, response.Code, response.Body)
			}
			if commands, audits := f.counts(t); commands != 0 || audits != 0 {
				t.Fatalf("%s effects commands=%d audits=%d", tc.name, commands, audits)
			}
		})
	}
	for _, body := range []string{`{"command":"EnableLostMode"}`, `{"command":"EnableLostMode","footnote":"only"}`, `{"command":"PlayLostModeSound","message":"x"}`, `{"command":"EraseDevice"}`, `{"command":"RestartDevice"}`, `{"command":"EnableLostMode","message":" padded"}`, `{"command":"EnableLostMode","message":"` + strings.Repeat("m", lostmode.MaximumFieldLength+1) + `"}`} {
		if response := f.post(t, body, "malformed-"+uuid.NewString()); response.Code != http.StatusBadRequest {
			t.Fatalf("malformed %s = %d", body, response.Code)
		}
	}
}

func TestMDMLostModeEnqueueIsAuthorizedAndValueFree(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"owner", "admin"} {
		t.Run(role, func(t *testing.T) {
			f := newLostModeFixture(t, role)
			ctx := context.Background()
			for _, tc := range []struct{ command, body string }{
				{"EnableLostMode", lostModeEnableBody},
				{"PlayLostModeSound", `{"command":"PlayLostModeSound"}`},
				{"DeviceLocation", `{"command":"DeviceLocation"}`},
				{"DisableLostMode", `{"command":"DisableLostMode"}`},
			} {
				response := f.post(t, tc.body, "enqueue-"+uuid.NewString())
				if response.Code != http.StatusAccepted {
					t.Fatalf("%s = %d %s", tc.command, response.Code, response.Body)
				}
				var receipt lostmode.Receipt
				if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil || receipt.State != "queued" || receipt.Command != tc.command {
					t.Fatalf("receipt=%s err=%v", response.Body, err)
				}
				var wire []byte
				if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT raw_payload FROM mdm_commands WHERE command_uuid=$1 AND request_type=$2`, receipt.CommandUUID.String(), tc.command).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				var payload map[string]any
				if err := plist.Unmarshal(wire, &payload); err != nil {
					t.Fatal(err)
				}
				fields, _ := payload["Command"].(map[string]any)
				if fields["RequestType"] != tc.command {
					t.Fatalf("wire=%v", payload)
				}
				if tc.command == "EnableLostMode" && (fields["Message"] != lostModeMessage || fields["PhoneNumber"] != lostModePhone || fields["Footnote"] != lostModeFootnote) {
					t.Fatalf("enable wire=%v", fields)
				}
			}
			var audits int
			var leaked int
			if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events WHERE event_type='mdm.lost-mode.requested' AND actor_user_id=$1 AND subject_id=$2),(SELECT count(*) FROM audit_events WHERE data::text LIKE '%-value-not-audit%')+(SELECT count(*) FROM outbox_events WHERE payload::text LIKE '%-value-not-audit%')`, f.user, lostModeEnrolment).Scan(&audits, &leaked); err != nil || audits != 4 || leaked != 0 {
				t.Fatalf("audits=%d leaked=%d err=%v", audits, leaked, err)
			}
			// Replay returns the original receipt; a different body under the key conflicts.
			first := f.post(t, `{"command":"PlayLostModeSound"}`, "lost-mode-replay-0001")
			replay := f.post(t, `{"command":"PlayLostModeSound"}`, "lost-mode-replay-0001")
			if first.Code != 202 || replay.Code != 202 || replay.Body.String() != first.Body.String() {
				t.Fatalf("replay=%d %s first=%s", replay.Code, replay.Body, first.Body)
			}
			if conflict := f.post(t, `{"command":"DisableLostMode"}`, "lost-mode-replay-0001"); conflict.Code != 409 {
				t.Fatalf("conflict=%d", conflict.Code)
			}
			// Owner decision P4 (#1550): Lost Mode is routine, so a sign-in
			// proof a day old still enqueues and reads the location. (Until P4
			// a stale proof was the first denial below.)
			f.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day'`)
			if response := f.post(t, `{"command":"PlayLostModeSound"}`, "aged-proof-"+uuid.NewString()); response.Code != 202 {
				t.Fatalf("aged proof: enqueue=%d %s, want routine 202", response.Code, response.Body)
			}
			if response := f.location(t); response.Code == 403 || response.Code == 401 {
				t.Fatalf("aged proof: location=%d %s, want routine", response.Code, response.Body)
			}
			// An ended identity is refused with the session, a role without the
			// capability by the service, and both before any effect.
			before, _ := f.counts(t)
			for _, denial := range []struct {
				sql  string
				want int
			}{
				{`UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp()`, 401},
				{`UPDATE oidc_identities SET state='active',disabled_at=NULL; UPDATE access_assignments SET role='operator'`, 403},
				{`UPDATE access_assignments SET role='auditor'`, 403},
			} {
				f.exec(t, denial.sql)
				if response := f.post(t, `{"command":"PlayLostModeSound"}`, "denied-"+uuid.NewString()); response.Code != denial.want {
					t.Fatalf("%s: enqueue=%d %s", denial.sql, response.Code, response.Body)
				}
				if response := f.location(t); response.Code != denial.want {
					t.Fatalf("%s: location=%d %s", denial.sql, response.Code, response.Body)
				}
			}
			if after, _ := f.counts(t); after != before {
				t.Fatalf("denied effects %d -> %d", before, after)
			}
		})
	}
}

func lostModeResult(commandUUID, status string, body string) mdmcommand.Result {
	raw := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CommandUUID</key><string>` + commandUUID + `</string><key>Status</key><string>` + status + `</string>` + body + `<key>UDID</key><string>lost-mode-device</string></dict></plist>`
	return mdmcommand.Result{CommandUUID: commandUUID, Status: status, Raw: []byte(raw)}
}

func TestMDMLocationRetentionAndAuditedRead(t *testing.T) {
	t.Parallel()
	f := newLostModeFixture(t, "owner")
	ctx := context.Background()
	queue := mdmcommand.NewPostgresQueue(f.h.ApplicationPool()).WithLocationRetention(2 * time.Hour)
	enrolment := uuid.MustParse(lostModeEnrolment)
	response := f.post(t, `{"command":"DeviceLocation"}`, "locate-"+uuid.NewString())
	if response.Code != 202 {
		t.Fatalf("locate=%d %s", response.Code, response.Body)
	}
	reply, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || reply.Command == nil || reply.Command.RequestType != "DeviceLocation" {
		t.Fatalf("offer=%+v err=%v", reply, err)
	}
	const coordinates = `<key>Latitude</key><real>51.501364</real><key>Longitude</key><real>-0.14189</real><key>HorizontalAccuracy</key><real>12.5</real><key>VerticalAccuracy</key><real>3</real><key>Altitude</key><real>20</real><key>Speed</key><real>0</real><key>Course</key><real>-1</real><key>Timestamp</key><date>2026-10-17T10:00:00Z</date>`
	if _, err = queue.ReportAndNext(ctx, enrolment, lostModeResult(reply.Command.UUID, "Acknowledged", coordinates)); err != nil {
		t.Fatal(err)
	}
	var retained time.Duration
	var leaked int
	if err = f.h.ApplicationPool().QueryRow(ctx, `SELECT EXTRACT(EPOCH FROM expires_at-received_at)::bigint*1000000000,(SELECT count(*) FROM mdm_command_results WHERE convert_from(raw_payload,'UTF8') ~ '(Latitude|Longitude|51\.50)')+(SELECT count(*) FROM mdm_command_result_history WHERE convert_from(raw_payload,'UTF8') ~ '(Latitude|Longitude|51\.50)') FROM mdm_device_locations WHERE enrolment_id=$1`, lostModeEnrolment).Scan(&retained, &leaked); err != nil || retained != 2*time.Hour || leaked != 0 {
		t.Fatalf("retained=%s leaked=%d err=%v", retained, leaked, err)
	}
	read := f.location(t)
	var body lostmode.LocationRead
	if err = json.Unmarshal(read.Body.Bytes(), &body); read.Code != 200 || err != nil || body.Location == nil || body.Location.Latitude != 51.501364 || body.Location.Longitude != -0.14189 || body.Location.HorizontalAccuracy == nil || *body.Location.HorizontalAccuracy != 12.5 || body.Location.ReportedAt == nil || !body.Location.ReportedAt.Equal(time.Date(2026, 10, 17, 10, 0, 0, 0, time.UTC)) || read.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("read=%d %s err=%v", read.Code, read.Body, err)
	}
	audits := func() (present, absent int) {
		t.Helper()
		if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER (WHERE data='{"schemaVersion":1,"present":true}'::jsonb),count(*) FILTER (WHERE data='{"schemaVersion":1,"present":false}'::jsonb) FROM audit_events WHERE event_type='mdm.location.read' AND actor_user_id=$1 AND subject_id=$2`, f.user, lostModeEnrolment).Scan(&present, &absent); err != nil {
			t.Fatal(err)
		}
		return present, absent
	}
	if present, absent := audits(); present != 1 || absent != 0 {
		t.Fatalf("read audits present=%d absent=%d", present, absent)
	}
	// Lowering the configured retention shortens a fix recorded under a longer
	// one: received 90 minutes ago, recorded expiry still ahead, 1-hour setting.
	f.exec(t, `UPDATE mdm_device_locations SET received_at=clock_timestamp()-interval '90 minutes',expires_at=clock_timestamp()+interval '30 minutes'`)
	if swept, err := lostmode.SweepExpiredLocations(ctx, f.h.ApplicationPool(), time.Now(), 7*24*time.Hour); err != nil || swept != 0 {
		t.Fatalf("seven-day sweep removed an unexpired fix: %d err=%v", swept, err)
	}
	shorter := chi.NewRouter()
	if err = httpapi.MountMDMLostModeRoutes(shorter, httpapi.MDMLostModeRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: lostmode.NewService(f.h.ApplicationPool(), audit.NewPostgresAppender()).WithLocationRetention(time.Hour), ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	lowered := ownerLogRequestWithCredentials(http.MethodGet, "/api/v1/mdm/enrolments/"+lostModeEnrolment+"/location", nil, f.token, f.csrf)
	lowered.Header.Set("Sec-Fetch-Site", "same-origin")
	lowered.Header.Set("Sec-Fetch-Mode", "cors")
	loweredResponse := httptest.NewRecorder()
	shorter.ServeHTTP(loweredResponse, lowered)
	if err = json.Unmarshal(loweredResponse.Body.Bytes(), &body); loweredResponse.Code != 200 || err != nil || body.Location != nil {
		t.Fatalf("lowered retention read=%d %s", loweredResponse.Code, loweredResponse.Body)
	}
	if present, absent := audits(); present != 1 || absent != 1 {
		t.Fatalf("lowered read audits present=%d absent=%d", present, absent)
	}
	f.exec(t, `INSERT INTO mdm_device_locations(enrolment_id,command_id,latitude,longitude,received_at,expires_at) SELECT $1,id,1,1,clock_timestamp()-interval '90 minutes',clock_timestamp()+interval '30 minutes' FROM mdm_commands WHERE request_type='DeviceLocation'`, lostModeEnrolment)
	if swept, err := lostmode.SweepExpiredLocations(ctx, f.h.ApplicationPool(), time.Now(), time.Hour); err != nil || swept != 1 {
		t.Fatalf("lowered sweep=%d err=%v", swept, err)
	}
	if _, err := lostmode.SweepExpiredLocations(ctx, f.h.ApplicationPool(), time.Now(), 30*time.Minute); err == nil {
		t.Fatal("out-of-bounds sweep retention accepted")
	}
	// Expiry: a fix past its recorded expiry is deleted and never returned,
	// and that read is audited too.
	f.exec(t, `INSERT INTO mdm_device_locations(enrolment_id,command_id,latitude,longitude,received_at,expires_at) SELECT $1,id,1,1,clock_timestamp()-interval '3 hours',clock_timestamp()-interval '1 hour' FROM mdm_commands WHERE request_type='DeviceLocation'`, lostModeEnrolment)
	expired := f.location(t)
	if err = json.Unmarshal(expired.Body.Bytes(), &body); expired.Code != 200 || err != nil || body.Location != nil {
		t.Fatalf("expired read=%d %s", expired.Code, expired.Body)
	}
	var rows int
	if err = f.h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_device_locations`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("expired fix retained rows=%d err=%v", rows, err)
	}
	if present, absent := audits(); present != 1 || absent != 2 {
		t.Fatalf("expired read audits present=%d absent=%d", present, absent)
	}
	var coordinatesInAudit int
	if err = f.h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE data::text ~ '(51\.50|0\.14|atitude|ongitude)'`).Scan(&coordinatesInAudit); err != nil || coordinatesInAudit != 0 {
		t.Fatalf("coordinates in audit=%d err=%v", coordinatesInAudit, err)
	}
	// The maintenance sweep deletes an expired fix nobody read.
	f.exec(t, `INSERT INTO mdm_device_locations(enrolment_id,command_id,latitude,longitude,received_at,expires_at) SELECT $1,id,1,1,clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour' FROM mdm_commands WHERE request_type='DeviceLocation'`, lostModeEnrolment)
	if swept, err := lostmode.SweepExpiredLocations(ctx, f.h.ApplicationPool(), time.Now(), 7*24*time.Hour); err != nil || swept != 1 {
		t.Fatalf("sweep=%d err=%v", swept, err)
	}
}

func TestMDMLostModeRefusalParksInsteadOfRetrying(t *testing.T) {
	t.Parallel()
	f := newLostModeFixture(t, "owner")
	ctx := context.Background()
	queue := mdmcommand.NewPostgresQueue(f.h.ApplicationPool())
	enrolment := uuid.MustParse(lostModeEnrolment)
	for _, body := range []string{lostModeEnableBody, `{"command":"PlayLostModeSound"}`} {
		if response := f.post(t, body, "park-"+uuid.NewString()); response.Code != 202 {
			t.Fatalf("enqueue=%d %s", response.Code, response.Body)
		}
	}
	// A third command queued by another producer is refused with 12078.
	f.exec(t, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES('55555555-5555-4555-8555-555555555555','parked-inventory','DeviceInformation',decode('01','hex'),clock_timestamp()+interval '1 hour')`)
	f.exec(t, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES(gen_random_uuid(),$1,'55555555-5555-4555-8555-555555555555',3,'queued')`, lostModeEnrolment)
	reply, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || reply.Command == nil || reply.Command.RequestType != "EnableLostMode" {
		t.Fatalf("enable offer=%+v err=%v", reply, err)
	}
	reply, err = queue.ReportAndNext(ctx, enrolment, lostModeResult(reply.Command.UUID, "Acknowledged", ""))
	if err != nil || reply.Command == nil || reply.Command.RequestType != "PlayLostModeSound" {
		t.Fatalf("sound offer=%+v err=%v", reply, err)
	}
	reply, err = queue.ReportAndNext(ctx, enrolment, lostModeResult(reply.Command.UUID, "Acknowledged", ""))
	if err != nil || reply.Command == nil || reply.Command.UUID != "parked-inventory" {
		t.Fatalf("inventory offer=%+v err=%v", reply, err)
	}
	const refusal = `<key>ErrorChain</key><array><dict><key>ErrorCode</key><integer>12078</integer><key>ErrorDomain</key><string>MCMDMErrorDomain</string><key>LocalizedDescription</key><string>The device is in Lost Mode.</string></dict></array>`
	reply, err = queue.ReportAndNext(ctx, enrolment, lostModeResult("parked-inventory", "Error", refusal))
	if err != nil || reply.Command != nil {
		t.Fatalf("after refusal reply=%+v err=%v; want no further command", reply, err)
	}
	var state, reason string
	var alarms int
	if err = f.h.ApplicationPool().QueryRow(ctx, `SELECT q.state,q.park_reason,(SELECT count(*) FROM mdm_command_queue_alarms a WHERE a.queue_id=q.id AND a.alarm_kind='lost-mode') FROM mdm_enrolment_queue q WHERE q.command_id='55555555-5555-4555-8555-555555555555'`).Scan(&state, &reason, &alarms); err != nil || state != "parked" || reason != "lost-mode" || alarms != 1 {
		t.Fatalf("state=%s reason=%s alarms=%d err=%v", state, reason, alarms, err)
	}
	// The parked command is never offered again, so nothing retries it.
	for range 3 {
		if reply, err = queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"}); err != nil || reply.Command != nil {
			t.Fatalf("parked command re-offered: %+v err=%v", reply, err)
		}
	}
	// Any other error still fails terminally, as before.
	f.exec(t, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES('66666666-6666-4666-8666-666666666666','failed-inventory','DeviceInformation',decode('01','hex'),clock_timestamp()+interval '1 hour')`)
	f.exec(t, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES(gen_random_uuid(),$1,'66666666-6666-4666-8666-666666666666',4,'queued')`, lostModeEnrolment)
	if reply, err = queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"}); err != nil || reply.Command == nil {
		t.Fatalf("second offer=%+v err=%v", reply, err)
	}
	if _, err = queue.ReportAndNext(ctx, enrolment, lostModeResult("failed-inventory", "Error", `<key>ErrorChain</key><array><dict><key>ErrorCode</key><integer>12021</integer><key>ErrorDomain</key><string>MCMDMErrorDomain</string></dict></array>`)); err != nil {
		t.Fatal(err)
	}
	if err = f.h.ApplicationPool().QueryRow(ctx, `SELECT state FROM mdm_enrolment_queue WHERE command_id='66666666-6666-4666-8666-666666666666'`).Scan(&state); err != nil || state != "failed" {
		t.Fatalf("ordinary error state=%s err=%v", state, err)
	}
	// The enrolment read lists the 12078 park for the console.
	service, err := deviceread.NewService(f.h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	service.WithEnrolmentRuntime(true, true).WithLostModeRuntime(true)
	var session string
	if err = f.h.ApplicationPool().QueryRow(ctx, `SELECT id::text FROM sessions`).Scan(&session); err != nil {
		t.Fatal(err)
	}
	detail, err := service.Enrolment(ctx, auth.Session{ID: session, UserID: f.user, Scope: auth.GeneralSession}, lostModeEnrolment)
	if err != nil || detail.LostMode == nil || len(detail.LostMode.Parked) != 1 || detail.LostMode.Parked[0].CommandUUID != "parked-inventory" || detail.LostMode.Parked[0].Command != "DeviceInformation" {
		t.Fatalf("lost mode read=%+v err=%v", detail.LostMode, err)
	}
}

func TestMDMEnrolmentLostModeActionAvailability(t *testing.T) {
	t.Parallel()
	f := newLostModeFixture(t, "owner")
	ctx := context.Background()
	service, err := deviceread.NewService(f.h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	service.WithEnrolmentRuntime(true, true).WithLostModeRuntime(true)
	var sessionID string
	if err = f.h.ApplicationPool().QueryRow(ctx, `SELECT id::text FROM sessions`).Scan(&sessionID); err != nil {
		t.Fatal(err)
	}
	session := auth.Session{ID: sessionID, UserID: f.user, Scope: auth.GeneralSession}
	read := func() map[string]deviceread.EnrolmentAction {
		t.Helper()
		detail, err := service.Enrolment(ctx, session, lostModeEnrolment)
		if err != nil {
			t.Fatal(err)
		}
		if detail.LostMode == nil {
			return nil
		}
		actions := map[string]deviceread.EnrolmentAction{}
		for _, action := range detail.LostMode.Actions {
			actions[action.Action] = action
		}
		return actions
	}
	want := []string{"enable-lost-mode", "play-lost-mode-sound", "request-location", "disable-lost-mode", "read-location"}
	actions := read()
	for _, name := range want {
		if !actions[name].Available {
			t.Fatalf("supervised %s unavailable: %+v", name, actions[name])
		}
	}
	for _, tc := range []struct{ sql, reason string }{
		{`UPDATE mdm_enrolments SET supervised=false`, "Requires a supervised iPhone or iPad."},
		{`UPDATE mdm_enrolments SET supervised=true,enrolment_type='user-enrollment-device'`, "Not available for User Enrollment."},
	} {
		f.exec(t, tc.sql)
		actions = read()
		for _, name := range want {
			if actions[name].Available || actions[name].Reason == nil || *actions[name].Reason != tc.reason {
				t.Fatalf("%s: %s=%+v", tc.sql, name, actions[name])
			}
		}
	}
	f.exec(t, `UPDATE mdm_enrolments SET enrolment_type='device'; UPDATE mdm_devices SET platform='macos',model_family='Mac',operating_system='macOS'`)
	if actions = read(); actions != nil {
		t.Fatalf("macOS lists Lost Mode: %+v", actions)
	}
	f.exec(t, `UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS'; UPDATE access_assignments SET role='operator'`)
	if actions = read(); actions != nil {
		t.Fatalf("operator sees Lost Mode: %+v", actions)
	}
}

// A retained fix never outlives its holder: re-Authenticate purges it in the
// Authenticate transaction, retirement and check-out purge it, and a read for
// an inactive or retired holder is refused (409) without a disclosure audit.
func TestMDMLocationPurgedWithItsHolder(t *testing.T) {
	t.Parallel()
	f := newLostModeFixture(t, "owner")
	ctx := context.Background()
	f.exec(t, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES('99999999-9999-4999-8999-999999999999','fix-command','DeviceLocation',decode('01','hex'),clock_timestamp()+interval '1 hour')`)
	fix := func() {
		t.Helper()
		f.exec(t, `INSERT INTO mdm_device_locations(enrolment_id,command_id,latitude,longitude,received_at,expires_at) VALUES($1,'99999999-9999-4999-8999-999999999999',51.5,-0.14,clock_timestamp(),clock_timestamp()+interval '2 hours')`, lostModeEnrolment)
	}
	fixes := func() int {
		t.Helper()
		var count int
		if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_device_locations`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	readAudits := func() int {
		t.Helper()
		var count int
		if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.location.read'`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	refused := func(name string) {
		t.Helper()
		before := readAudits()
		if response := f.location(t); response.Code != http.StatusConflict || strings.Contains(response.Body.String(), "51.5") {
			t.Fatalf("%s: read=%d %s; want 409 without the fix", name, response.Code, response.Body)
		}
		if after := readAudits(); after != before {
			t.Fatalf("%s: refused read audited as a disclosure (%d -> %d)", name, before, after)
		}
	}
	fix()
	if response := f.location(t); response.Code != 200 || !strings.Contains(response.Body.String(), "51.5") {
		t.Fatalf("active read=%d %s", response.Code, response.Body)
	}
	// Re-Authenticate through the production check-in transaction. This
	// fixture has no issuance provenance to archive, so it carries no live
	// issued rights; the location read does not depend on them.
	f.exec(t, `DELETE FROM mdm_issued_access_rights`)
	if err := checkin.NewPostgresService(f.h.ApplicationPool(), nil).Authenticate(ctx, &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: f.device}}); err != nil {
		t.Fatal(err)
	}
	if got := fixes(); got != 0 {
		t.Fatalf("re-Authenticate kept %d fixes", got)
	}
	refused("after Authenticate")

	// Retirement: the production retirement update checks the holder out.
	f.exec(t, `UPDATE mdm_enrolments SET enabled=true,checked_out=false,topic='com.apple.mgmt.test',push_magic='magic',token_hex='aa',token_update_tally=1`)
	fix()
	retirement := uuid.New()
	f.exec(t, `INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count) VALUES($1,sha256('lost-mode-retirement'::bytea),$2,sha256('lost-mode-fingerprint'::bytea),$3,$4,clock_timestamp(),1,1,1,0)`, retirement, f.user, lostModeEnrolment, f.device)
	f.exec(t, `INSERT INTO mdm_retired_device_channels(device_channel_id,retirement_id,retired_at) VALUES($1,$2,clock_timestamp())`, f.device, retirement)
	f.exec(t, `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL,updated_at=clock_timestamp() WHERE device_channel_id=$1`, f.device)
	if got := fixes(); got != 0 {
		t.Fatalf("retirement kept %d fixes", got)
	}
	refused("retired")

	// A retired channel refuses the read even if its row were re-enabled, and
	// the sweep removes such a fix.
	f.exec(t, `UPDATE mdm_enrolments SET enabled=true,checked_out=false,topic='com.apple.mgmt.test',push_magic='magic',token_hex='aa',token_update_tally=1`)
	fix()
	refused("retired channel")
	if swept, err := lostmode.SweepExpiredLocations(ctx, f.h.ApplicationPool(), time.Now(), 7*24*time.Hour); err != nil || swept != 1 || fixes() != 0 {
		t.Fatalf("retired-channel sweep=%d err=%v", swept, err)
	}
}
