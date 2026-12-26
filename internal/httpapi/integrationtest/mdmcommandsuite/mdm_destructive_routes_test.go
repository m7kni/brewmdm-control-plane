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
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const destructiveEnrolment = "55555555-5555-4555-8555-555555555555"
const destructiveBrowserSerial = "synthetic-route-serial"

type destructiveRouteFixture struct {
	h           *testdb.Harness
	router      http.Handler
	token, csrf []byte
	user        string
}

func newDestructiveRouteFixture(t *testing.T, role string) destructiveRouteFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startMDMDeclarationSyncHarness(t)
	f := destructiveRouteFixture{h: h, token: bytes.Repeat([]byte{0x61}, 32), csrf: bytes.Repeat([]byte{0x62}, 32), user: uuid.NewString()}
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
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,serial_number) VALUES('destructive-device','ios','iPhone','iOS','27.0',$1)`, destructiveBrowserSerial)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,'destructive-device','destructive-device','device',true,true,'com.apple.mgmt.test','magic','aa',1)`, destructiveEnrolment)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, destructiveEnrolment)
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='destructive-device'`)
	exec(`INSERT INTO mdm_device_os_observations(device_channel_id,os_version,observed_at,authentication_generation,source_kind,source_id) SELECT device_channel_id,os_version,clock_timestamp(),authentication_generation,'authenticate',authentication_generation FROM mdm_devices WHERE device_channel_id='destructive-device'`)
	router := chi.NewRouter()
	if err := httpapi.MountMDMDestructiveRoutes(router, httpapi.MDMDestructiveRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: destructive.NewService(h.ApplicationPool(), audit.NewPostgresAppender(), nil), ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	f.router = router
	return f
}

func (f destructiveRouteFixture) post(t *testing.T, body, key string) *httptest.ResponseRecorder {
	t.Helper()
	request := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/mdm/enrolments/"+destructiveEnrolment+"/destructive-commands", bytes.NewBufferString(body), f.token, f.csrf)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", key)
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response
}

func (f destructiveRouteFixture) commands(t *testing.T) int {
	t.Helper()
	var count int
	if err := f.h.ApplicationPool().QueryRow(context.Background(), `SELECT count(*) FROM mdm_commands`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

const destructiveEraseBody = `{"command":"EraseDevice","confirmation":"ERASE ` + destructiveEnrolment + `","preserveDataPlan":true}`
const browserSerialField = `,"confirmationSerial":"` + destructiveBrowserSerial + `"`
const destructiveBrowserEraseBody = `{"command":"EraseDevice","confirmation":"ERASE ` + destructiveEnrolment + `","preserveDataPlan":true` + browserSerialField + `}`
const destructiveBrowserLockBody = `{"command":"DeviceLock","confirmation":"LOCK ` + destructiveEnrolment + `"` + browserSerialField + `}`
const rtsProfileReference = "77777777-7777-4777-8777-777777777777"
const rtsIntentFields = `,"returnToService":{"mode":"ade","wifiProfileId":"` + rtsProfileReference + `"}`
const rtsConfirmedPrefix = `{"command":"EraseDevice","confirmation":"RETURN TO SERVICE ` + destructiveEnrolment + `"`

func TestMDMDestructiveRouteAuthorityPerRole(t *testing.T) {
	t.Parallel()
	for role, want := range map[string]int{"owner": 202, "admin": 202, "operator": 403, "auditor": 403} {
		t.Run(role, func(t *testing.T) {
			f := newDestructiveRouteFixture(t, role)
			response := f.post(t, destructiveBrowserEraseBody, "destructive-role-"+uuid.NewString())
			if response.Code != want {
				t.Fatalf("%s = %d %s; want %d", role, response.Code, response.Body, want)
			}
			if want != 202 {
				if f.commands(t) != 0 {
					t.Fatal("refused role queued a command")
				}
				return
			}
			var receipt destructive.Receipt
			if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil || receipt.State != "queued" || receipt.Command != "EraseDevice" || receipt.EnrolmentID.String() != destructiveEnrolment {
				t.Fatalf("receipt=%s err=%v", response.Body, err)
			}
		})
	}
}

func TestMDMDestructiveRouteRefusesUnsupportedReturnToServiceMode(t *testing.T) {
	t.Parallel()
	f := newDestructiveRouteFixture(t, "owner")
	// The same non-erase confirmation reaches the confirmation check only
	// without the unsupported field. Neither request authorises plain erase.
	const prefix = `{"command":"EraseDevice","confirmation":"RETURN TO SERVICE ` + destructiveEnrolment + `"` + browserSerialField
	assertRefusal := func(body, key, wantParameter string) {
		t.Helper()
		response := f.post(t, body, key)
		var failure struct {
			Error     string `json:"error"`
			Parameter string `json:"parameter"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &failure); err != nil {
			t.Fatal(err)
		}
		if response.Code != http.StatusBadRequest || failure.Error != "invalid-request" || failure.Parameter != wantParameter {
			t.Fatalf("refusal: status=%d error=%q parameter=%q; want 400 invalid-request parameter=%q", response.Code, failure.Error, failure.Parameter, wantParameter)
		}
	}
	assertRefusal(prefix+`}`, "rts-confirmation-control-01", "confirmation")
	assertRefusal(prefix+`,"eraseMode":"return-to-service-ade"}`, "rts-unsupported-mode-01", "")
	// An exact ordinary erase confirmation cannot make the unknown RTS mode
	// or a stored profile reference disappear and queue a plain erase instead.
	const ordinaryErase = `{"command":"EraseDevice","confirmation":"ERASE ` + destructiveEnrolment + `"` + browserSerialField
	assertRefusal(ordinaryErase+`,"eraseMode":"return-to-service-ade"}`, "rts-ordinary-phrase-01", "")
	assertRefusal(ordinaryErase+`,"returnToService":{"enrolmentPath":"profile","wifiProfileId":"77777777-7777-4777-8777-777777777777"}}`, "rts-ordinary-phrase-02", "")

	var commands, queue, receipts, auditEvents int
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT
		(SELECT count(*) FROM mdm_commands),
		(SELECT count(*) FROM mdm_enrolment_queue),
		(SELECT count(*) FROM mdm_remote_operation_receipts WHERE actor_user_id=$1),
		(SELECT count(*) FROM audit_events WHERE actor_user_id=$1 AND event_type='mdm.destructive-command.requested')`,
		f.user).Scan(&commands, &queue, &receipts, &auditEvents); err != nil {
		t.Fatal(err)
	}
	if commands != 0 || queue != 0 || receipts != 0 || auditEvents != 0 {
		t.Fatalf("refusal left commands=%d queue=%d receipts=%d audit=%d; want no destructive writes", commands, queue, receipts, auditEvents)
	}
}

func TestMDMDestructiveRouteReturnToServiceRefusalsAreBoundAndValueFree(t *testing.T) {
	t.Parallel()
	f := newDestructiveRouteFixture(t, "owner")
	const confirmed = rtsConfirmedPrefix + browserSerialField + rtsIntentFields + `}`
	const material = "synthetic-private-rts-material"
	assert := func(body, suffix string, status int, causePart, parameter string) {
		t.Helper()
		w := f.post(t, body, "rts-admission-"+suffix)
		var failure struct {
			Cause     string `json:"cause"`
			Parameter string `json:"parameter"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &failure); err != nil || w.Code != status ||
			!strings.Contains(failure.Cause, causePart) || failure.Parameter != parameter || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: refusal status=%d cause=%q parameter=%q", suffix, w.Code, failure.Cause, failure.Parameter)
		}
		for _, value := range []string{material, rtsProfileReference, destructiveBrowserSerial} {
			if bytes.Contains(w.Body.Bytes(), []byte(value)) {
				t.Fatalf("%s: refusal echoed a request value", suffix)
			}
		}
	}
	assert(rtsConfirmedPrefix+rtsIntentFields+`}`, "missing-serial", 400, "", "confirmation")
	assert(strings.Replace(confirmed, destructiveBrowserSerial, "wrong-serial", 1), "wrong-serial", 400, "", "confirmation")
	assert(strings.Replace(confirmed, "RETURN TO SERVICE", "ERASE", 1), "ordinary-confirmation", 400, "", "confirmation")
	assert(strings.Replace(confirmed, destructiveEnrolment, uuid.NewString(), 1), "wrong-enrolment", 400, "", "confirmation")
	for _, key := range []string{"WiFiProfileData", "MDMProfileData", "BootstrapToken"} {
		body := strings.TrimSuffix(confirmed, `}}`) + `,"` + key + `":"` + material + `"}}`
		assert(body, key, 400, "The request could not be validated.", "")
	}

	oidcExec(t, f.h, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, f.user)
	assert(confirmed, "operator", 403, "", "")
	oidcExec(t, f.h, `UPDATE access_assignments SET role='owner' WHERE user_id=$1`, f.user)
	assert(confirmed, "not-ade", 400, "not enrolled through Automated Device Enrollment", "")
	assert(strings.Replace(confirmed, `"ade"`, `"profile"`, 1), "profile-handoff", 400, "an authorised re-enrolment path", "")
	oidcExec(t, f.h, `UPDATE mdm_enrolments SET ade=true WHERE id=$1`, destructiveEnrolment)
	assert(confirmed, "ade-handoff", 400, "an authorised re-enrolment path", "")
	oidcExec(t, f.h, `UPDATE mdm_device_os_observations SET observed_at=clock_timestamp()-interval '1 year' WHERE device_channel_id='destructive-device'`)
	assert(confirmed, "unproven-version", 400, "a current OS version observation", "")
	oidcExec(t, f.h, `UPDATE mdm_devices SET os_version='16.7' WHERE device_channel_id='destructive-device'`)
	oidcExec(t, f.h, `UPDATE mdm_device_os_observations SET os_version='16.7', observed_at=clock_timestamp() WHERE device_channel_id='destructive-device'`)
	assert(confirmed, "old-version", 400, "reported OS version does not support", "")
	oidcExec(t, f.h, `UPDATE mdm_devices SET os_version='27.0', model_family='iPad', shared_ipad=true WHERE device_channel_id='destructive-device'`)
	assert(confirmed, "shared-ipad", 400, "Shared iPad", "")
	oidcExec(t, f.h, `UPDATE mdm_devices SET shared_ipad=false, model_family='iPhone' WHERE device_channel_id='destructive-device'`)
	oidcExec(t, f.h, `UPDATE mdm_enrolments SET ade=false, supervised=false WHERE id=$1`, destructiveEnrolment)
	assert(confirmed, "unsupervised", 400, "requires confirmed supervision", "")
	oidcExec(t, f.h, `UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, destructiveEnrolment)
	oidcExec(t, f.h, `DELETE FROM mdm_issued_access_rights WHERE enrolment_id=$1`, destructiveEnrolment)
	assert(confirmed, "no-issued-right", 400, "Issued access rights do not permit erase", "")
	oidcExec(t, f.h, `UPDATE mdm_devices SET platform='macos', model_family='Mac', operating_system='macOS' WHERE device_channel_id='destructive-device'`)
	assert(confirmed, "mac", 400, "Only an iPhone or iPad", "")

	var clean bool
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT
		NOT EXISTS(SELECT 1 FROM mdm_commands) AND NOT EXISTS(SELECT 1 FROM mdm_enrolment_queue)
		AND NOT EXISTS(SELECT 1 FROM mdm_remote_operation_receipts WHERE actor_user_id=$1)
		AND NOT EXISTS(SELECT 1 FROM audit_events WHERE actor_user_id=$1 AND event_type='mdm.destructive-command.requested')
		AND NOT EXISTS(SELECT 1 FROM mdm_rts_successor_handoffs) AND NOT EXISTS(SELECT 1 FROM mdm_rts_successor_bootstrap_escrow)`, f.user).Scan(&clean); err != nil || !clean {
		t.Fatalf("refusal wrote destructive effects: clean=%t, err=%v", clean, err)
	}
}

func TestMDMDestructiveRouteRefusesConfirmationMismatchAndClosedBody(t *testing.T) {
	t.Parallel()
	f := newDestructiveRouteFixture(t, "admin")
	mismatch := f.post(t, `{"command":"EraseDevice","confirmation":"ERASE 66666666-6666-4666-8666-666666666666"`+browserSerialField+`}`, "destructive-mismatch-0001")
	if mismatch.Code != 400 || !strings.Contains(mismatch.Body.String(), `"parameter":"confirmation"`) {
		t.Fatalf("mismatch = %d %s", mismatch.Code, mismatch.Body)
	}
	for _, body := range []string{
		`{"command":"EraseDevice","confirmation":"ERASE ` + destructiveEnrolment + `","returnToService":{"Enabled":true}` + browserSerialField + `}`,
		`{"command":"EraseDevice","confirmation":"ERASE ` + destructiveEnrolment + `","obliterationBehavior":"Always"` + browserSerialField + `}`,
		`{"command":"EraseDevice","confirmation":"ERASE ` + destructiveEnrolment + `","unlockToken":"AAAA"` + browserSerialField + `}`,
		`{"command":"EraseDevice"` + browserSerialField + `}`,
		`{"command":"RestartDevice","confirmation":"RESTART ` + destructiveEnrolment + `"` + browserSerialField + `}`,
		`{"command":"DeviceLock","confirmation":"LOCK ` + destructiveEnrolment + `","pin":"12345a"` + browserSerialField + `}`,
		`{"command":"EraseDevice","confirmation":"ERASE ` + destructiveEnrolment + `","preserveDataPlan":"yes"` + browserSerialField + `}`,
		`{"command":"ClearPasscode","confirmation":"CLEAR PASSCODE ` + destructiveEnrolment + `","message":"x"` + browserSerialField + `}`,
	} {
		if response := f.post(t, body, "destructive-closed-"+uuid.NewString()); response.Code != 400 {
			t.Fatalf("closed body = %d %s; want 400", response.Code, response.Body)
		}
	}
	// ClearPasscode with no escrowed UnlockToken is refused before any effect.
	if response := f.post(t, `{"command":"ClearPasscode","confirmation":"CLEAR PASSCODE `+destructiveEnrolment+`"`+browserSerialField+`}`, "destructive-no-escrow-01"); response.Code != 400 || strings.Contains(response.Body.String(), `"parameter":"confirmation"`) {
		t.Fatalf("missing escrow = %d %s", response.Code, response.Body)
	}
	if f.commands(t) != 0 {
		t.Fatal("refused request queued a command")
	}
	first := f.post(t, destructiveBrowserEraseBody, "destructive-replay-0001")
	replay := f.post(t, destructiveBrowserEraseBody, "destructive-replay-0001")
	if first.Code != 202 || replay.Code != 202 || replay.Body.String() != first.Body.String() || f.commands(t) != 1 {
		t.Fatalf("replay=%d %s first=%d %s", replay.Code, replay.Body, first.Code, first.Body)
	}
	if conflict := f.post(t, `{"command":"DeviceLock","confirmation":"LOCK `+destructiveEnrolment+`"`+browserSerialField+`}`, "destructive-replay-0001"); conflict.Code != 409 {
		t.Fatalf("conflict=%d", conflict.Code)
	}
}
