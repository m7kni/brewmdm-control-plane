package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

const (
	operatorReturnDevice = "fixture-operator-return"
	operatorReturnSerial = "SERIAL"
	operatorReturnModel  = "iPhone12,1"
	operatorReturnOS     = "27.0"
)

func operatorReturnProfile() ade.ProfileDefinition {
	return ade.ProfileDefinition{ProfileName: "Return fixture", URL: "https://control.example.invalid/mdm/v1/ade/enroll", IsMandatory: true, IsSupervised: true}
}

func TestMountedConfirmedADEReturnRequest(t *testing.T) {
	op, id, transport := enrolledReturnOperator(t)
	op.confirmAndPoll(t.Context(), t, id, transport)
}

func enrolledReturnOperator(t *testing.T) (mountedADEReturnOperator, uuid.UUID, *protocol.Transport) {
	return enrolledReturnPredecessor(t, true)
}

func enrolledReturnPredecessor(t *testing.T, automated bool) (mountedADEReturnOperator, uuid.UUID, *protocol.Transport) {
	f := newRuntimeADEFixtureForProfile(t, "ios", operatorReturnProfile(), time.Hour, nil)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	operator := mountADEReturnOperator(t, f)
	const device, serial = operatorReturnDevice, operatorReturnSerial
	cert, key := runtimeUserTokenSigner(t)
	if automated {
		f.seedUserTokenIdentity(ctx, t, cert, device)
	} else {
		f.seedUserTokenIdentity(ctx, t, cert, "")
	}
	transport := operatorReturnTransport(f, cert, key)
	for _, message := range []map[string]any{
		{"MessageType": "Authenticate", "UDID": device, "SerialNumber": serial, "ProductName": operatorReturnModel, "OSVersion": operatorReturnOS, "Topic": runtimeADEPushTopic},
		{"MessageType": "TokenUpdate", "UDID": device, "Topic": runtimeADEPushTopic, "PushMagic": "synthetic", "Token": []byte{1, 2, 3}},
	} {
		response, err := transport.DoCheckIn(ctx, bytes.NewReader(encodeOperatorReturn(t, message)))
		if err != nil {
			t.Fatal(err)
		}
		if err := response.Body.Close(); err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK {
			t.Fatalf("signed %s status %d", message["MessageType"], response.StatusCode)
		}
	}
	var enrolment uuid.UUID
	if err := f.h.MigrationPool().QueryRow(ctx, `UPDATE mdm_enrolments SET supervised=true WHERE device_channel_id=$1 AND enabled AND ade=$2 RETURNING id`, device, automated).Scan(&enrolment); err != nil {
		t.Fatal(err)
	}
	return operator, enrolment, transport
}

func operatorReturnTransport(f *runtimeADEFixture, cert *x509.Certificate, key crypto.PrivateKey) *protocol.Transport {
	return protocol.NewTransport(protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return cert, key, nil }), protocol.WithMDMURLs(f.server.URL+"/mdm/v1/connect", f.server.URL+"/mdm/v1/checkin"))
}

func encodeOperatorReturn(t *testing.T, value any) []byte {
	t.Helper()
	body, err := plist.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

type mountedADEReturnOperator struct {
	f      *runtimeADEFixture
	router http.Handler
	logs   *bytes.Buffer
}

func mountADEReturnOperator(t *testing.T, f *runtimeADEFixture) mountedADEReturnOperator {
	t.Helper()
	routes, materialiser, err := newMDMDestructiveRuntime(f.process, f.pool, auth.NewStore(f.pool), f.factory)
	if err != nil {
		t.Fatal(err)
	}
	f.mount(t, materialiser)
	lifecycle, err := newMDMEnrolmentLifecycleRuntime(f.process, f.pool, f.manager, auth.NewStore(f.pool), f.routes, f.prep.core)
	if err != nil {
		t.Fatal(err)
	}
	if err = bindProfileReturn(routes, materialiser, lifecycle, f.manager); err != nil {
		t.Fatal(err)
	}
	logs := new(bytes.Buffer)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "test", Ready: databaseReadiness{pool: f.pool}, MDMDestructive: routes, Logger: slog.New(slog.NewJSONHandler(logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return mountedADEReturnOperator{f: f, router: router, logs: logs}
}

type returnPost func(string, string, uuid.UUID, string) *httptest.ResponseRecorder

const canary = "synthetic-rts-network-canary"

func (op mountedADEReturnOperator) requestFixture(ctx context.Context, t *testing.T, enrolment uuid.UUID) (auth.Session, uuid.UUID, uuid.UUID, []byte, returnPost) {
	t.Helper()
	f := op.f
	owner := seedAuditStreamOwnerFreshness(ctx, t, f.h, "clock_timestamp()")
	tokenRaw, csrfRaw := sha256.Sum256([]byte("fixture-token-"+owner.ID)), sha256.Sum256([]byte("fixture-csrf-"+owner.ID))
	tokenDigest := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), tokenRaw[:]...))
	csrfDigest := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), csrfRaw[:]...))
	if _, err := f.h.MigrationPool().Exec(ctx, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, owner.ID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	token, csrf := base64.RawURLEncoding.EncodeToString(tokenRaw[:]), base64.RawURLEncoding.EncodeToString(csrfRaw[:])
	profile, mixed := uuid.New(), uuid.New()
	wifi := encodeOperatorReturn(t, map[string]any{
		"PayloadType": "Configuration", "PayloadIdentifier": "example.test.return", "PayloadUUID": profile.String(), "PayloadVersion": 1,
		"PayloadContent": []map[string]any{{"PayloadType": "com.apple.wifi.managed", "PayloadIdentifier": "example.test.return.wifi", "PayloadUUID": uuid.NewString(), "PayloadVersion": 1, "SSID_STR": canary, "EncryptionType": "None"}},
	})
	for id, payloads := range map[uuid.UUID][]string{profile: {"com.apple.wifi.managed"}, mixed: {"com.apple.wifi.managed", "com.apple.mdm"}} {
		if _, err := f.h.MigrationPool().Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($1,$2,$1,$3,sha256($3),$4,'raw_upload')`, id, "example.test.return."+id.String(), wifi, payloads); err != nil {
			t.Fatal(err)
		}
	}
	post := func(phrase, mode string, wifiProfile uuid.UUID, key string) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(map[string]any{"command": "EraseDevice", "confirmation": phrase + enrolment.String(), "confirmationSerial": operatorReturnSerial,
			"returnToService": map[string]string{"mode": mode, "wifiProfileId": wifiProfile.String()}, "preserveDataPlan": true})
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequestWithContext(ctx, http.MethodPost, f.process.PublicOrigin+"/api/v1/mdm/enrolments/"+enrolment.String()+"/destructive-commands", bytes.NewReader(body))
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: token, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		request.Header.Set("X-CSRF-Token", csrf)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", f.process.PublicOrigin)
		request.Header.Set("Idempotency-Key", key)
		response := httptest.NewRecorder()
		op.router.ServeHTTP(response, request)
		return response
	}
	return owner, profile, mixed, wifi, post
}
func (op mountedADEReturnOperator) confirmAndPoll(ctx context.Context, t *testing.T, enrolment uuid.UUID, transport *protocol.Transport) uuid.UUID {
	t.Helper()
	f := op.f
	owner, profile, mixed, wifi, post := op.requestFixture(ctx, t, enrolment)
	const keyValue = "synthetic-ade-return-request"
	if w := post("ERASE ", "ade", profile, keyValue); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"parameter":"confirmation"`) {
		t.Fatalf("ordinary confirmation authorised return: status %d", w.Code)
	}
	// The stored profile otherwise meets every Wi-Fi eligibility check. Both
	// spellings become the same supported variable when decoded as a plist.
	for _, template := range []struct{ name, marker string }{
		{"literal", "{{serial_number}}"},
		{"XML-escaped", "&#123;&#123;serial_number&#125;&#125;"},
	} {
		id := uuid.New()
		raw := bytes.Replace(wifi, []byte(profile.String()), []byte(id.String()), 1)
		raw = bytes.Replace(raw, []byte(canary), []byte(canary+"-"+template.marker), 1)
		if _, err := f.h.MigrationPool().Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($1,$2,$1,$3,sha256($3),ARRAY['com.apple.wifi.managed'],'raw_upload')`, id, "example.test.return."+id.String(), raw); err != nil {
			t.Fatal(err)
		}
		refusal := post("RETURN TO SERVICE ", "ade", id, uuid.NewString())
		if refusal.Code != http.StatusBadRequest {
			t.Fatalf("stored %s Wi-Fi template: got HTTP %d, want 400", template.name, refusal.Code)
		}
		if !strings.Contains(refusal.Body.String(), "no template variables") || refusal.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("template refusal did not give a no-store profile eligibility reason")
		}
		for _, output := range [][]byte{refusal.Body.Bytes(), op.logs.Bytes()} {
			for _, value := range []string{canary, "serial_number", id.String(), base64.StdEncoding.EncodeToString(raw)} {
				if bytes.Contains(output, []byte(value)) {
					t.Fatal("template refusal disclosed stored profile data")
				}
			}
		}
	}
	var noEffects bool
	if err := f.pool.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM mdm_commands WHERE request_type='EraseDevice')
 AND NOT EXISTS(SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.request_type='EraseDevice')
 AND NOT EXISTS(SELECT 1 FROM mdm_rts_successor_handoffs)
 AND NOT EXISTS(SELECT 1 FROM mdm_remote_operation_receipts WHERE actor_user_id=$1)
 AND NOT EXISTS(SELECT 1 FROM audit_events WHERE actor_user_id=$1 AND event_type='mdm.destructive-command.requested')`, owner.UserID).Scan(&noEffects); err != nil || !noEffects {
		t.Fatalf("template refusal left destructive effects: clean=%t err=%v", noEffects, err)
	}
	w := post("RETURN TO SERVICE ", "ade", profile, keyValue)
	if w.Code != http.StatusAccepted {
		t.Fatalf("eligible confirmed ADE return: got HTTP %d, want 202", w.Code)
	}
	var receipt destructive.Receipt
	if err := json.Unmarshal(w.Body.Bytes(), &receipt); err != nil || receipt.EnrolmentID != enrolment || receipt.CommandUUID == uuid.Nil || receipt.State != "queued" || receipt.Command != "EraseDevice" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("operator did not get an exact no-store queue receipt")
	}
	if replay := post("RETURN TO SERVICE ", "ade", profile, keyValue); replay.Code != http.StatusAccepted || replay.Body.String() != w.Body.String() {
		t.Fatal("identical return intent did not replay its original receipt")
	}
	if conflict := post("RETURN TO SERVICE ", "ade", mixed, keyValue); conflict.Code != http.StatusConflict {
		t.Fatalf("a changed Wi-Fi reference replayed a receipt: status %d", conflict.Code)
	}
	for _, id := range []uuid.UUID{uuid.New(), mixed} {
		refusal := post("RETURN TO SERVICE ", "ade", id, uuid.NewString())
		if refusal.Code != http.StatusBadRequest || !strings.Contains(refusal.Body.String(), "stored Wi-Fi profile") || strings.Contains(refusal.Body.String(), id.String()) {
			t.Fatalf("invalid Wi-Fi selection got HTTP %d without a value-free profile reason", refusal.Code)
		}
	}
	var exact bool
	var placeholder, fingerprint, auditData, storedReceipt []byte
	if err := f.pool.QueryRow(ctx, `SELECT
  h.mode='ade' AND h.state='queued' AND h.wifi_profile_id=$4 AND h.approved_session_id=$5 AND h.approved_by=$2
    AND q.enrolment_id=$3 AND q.state='queued' AND q.attempts=0
    AND (SELECT count(*) FROM mdm_rts_successor_handoffs)=1
    AND (SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$3 AND command_id IN (SELECT id FROM mdm_commands WHERE request_type='EraseDevice'))=1
    AND (SELECT count(*) FROM mdm_remote_operation_receipts WHERE actor_user_id=$2)=1
    AND (SELECT count(*) FROM audit_events WHERE actor_user_id=$2 AND event_type='mdm.destructive-command.requested')=1,
 c.raw_payload,r.request_fingerprint,a.data,r.response_json
 FROM mdm_rts_successor_handoffs h JOIN mdm_commands c ON c.id=h.command_id JOIN mdm_enrolment_queue q ON q.command_id=c.id
 JOIN audit_events a ON a.actor_user_id=$2 AND a.event_type='mdm.destructive-command.requested' AND a.data->>'returnToService'='ade'
 JOIN mdm_remote_operation_receipts r ON r.actor_user_id=$2 WHERE c.command_uuid=$1`, receipt.CommandUUID.String(), owner.UserID, enrolment, profile, owner.ID).Scan(&exact, &placeholder, &fingerprint, &auditData, &storedReceipt); err != nil || !exact {
		t.Fatalf("request did not persist exactly one bound handoff, receipt and value-free audit: exact=%t err=%v", exact, err)
	}
	wifiDigest := sha256.Sum256(wifi)
	for _, body := range [][]byte{w.Body.Bytes(), placeholder, fingerprint, auditData, storedReceipt, op.logs.Bytes()} {
		for _, marker := range [][]byte{[]byte(canary), []byte(base64.StdEncoding.EncodeToString(wifi)), wifiDigest[:], []byte("WiFiProfileData"), []byte("MDMProfileData"), []byte("BootstrapToken"), []byte(profile.String())} {
			if bytes.Contains(body, marker) {
				t.Fatal("return material or its reference leaked outside device delivery")
			}
		}
	}
	response, err := transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(encodeOperatorReturn(t, map[string]any{"Status": "Idle", "UDID": operatorReturnDevice})))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	var delivered struct {
		CommandUUID string
		Command     struct {
			RequestType      string
			PreserveDataPlan bool
			ReturnToService  struct {
				Enabled         bool
				WiFiProfileData []byte
				MDMProfileData  []byte
				BootstrapToken  []byte
			}
		}
	}
	if err != nil || response.StatusCode != http.StatusOK || plist.Unmarshal(body, &delivered) != nil || delivered.CommandUUID != receipt.CommandUUID.String() || delivered.Command.RequestType != "EraseDevice" || !delivered.Command.PreserveDataPlan || !delivered.Command.ReturnToService.Enabled || !bytes.Equal(delivered.Command.ReturnToService.WiFiProfileData, wifi) || delivered.Command.ReturnToService.MDMProfileData != nil || delivered.Command.ReturnToService.BootstrapToken != nil {
		t.Fatalf("signed poll did not receive the exact confirmed ADE return: status=%d", response.StatusCode)
	}
	var handoff uuid.UUID
	if err := f.pool.QueryRow(ctx, `SELECT h.id,h.state='delivered' AND h.delivered_at IS NOT NULL
 FROM mdm_rts_successor_handoffs h JOIN mdm_commands c ON c.id=h.command_id
 WHERE h.predecessor_enrolment_id=$1 AND c.command_uuid=$2`, enrolment, receipt.CommandUUID.String()).Scan(&handoff, &exact); err != nil || !exact {
		t.Fatalf("signed offer did not commit the successor handoff: exact=%t err=%v", exact, err)
	}
	return handoff
}
