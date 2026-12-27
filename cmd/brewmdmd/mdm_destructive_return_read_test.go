package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

func encodeADEReturnFixture(t *testing.T, value any) []byte {
	t.Helper()
	body, err := plist.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func seedMountedADEReturnEnrolment(ctx context.Context, t *testing.T, f *runtimeADEFixture, device, serial string) (uuid.UUID, *protocol.Transport) {
	t.Helper()
	cert, key := runtimeUserTokenSigner(t)
	f.seedUserTokenIdentity(ctx, t, cert, device)
	transport := protocol.NewTransport(protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return cert, key, nil }), protocol.WithMDMURLs(f.server.URL+"/mdm/v1/connect", f.server.URL+"/mdm/v1/checkin"))
	for _, message := range []map[string]any{
		{"MessageType": "Authenticate", "UDID": device, "SerialNumber": serial, "ProductName": "iPhone12,1", "OSVersion": "27.0", "Topic": runtimeADEPushTopic},
		{"MessageType": "TokenUpdate", "UDID": device, "Topic": runtimeADEPushTopic, "PushMagic": "synthetic", "Token": []byte{1, 2, 3}},
	} {
		response, err := transport.DoCheckIn(ctx, bytes.NewReader(encodeADEReturnFixture(t, message)))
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
	if err := f.h.MigrationPool().QueryRow(ctx, `UPDATE mdm_enrolments SET supervised=true WHERE device_channel_id=$1 AND enabled AND ade RETURNING id`, device).Scan(&enrolment); err != nil {
		t.Fatal(err)
	}
	return enrolment, transport
}

func TestMountedADEReturnChoices(t *testing.T) {
	f := newRuntimeADEFixtureForProfile(t, "ios", ade.ProfileDefinition{
		ProfileName: "Return fixture", URL: "https://control.example.invalid/mdm/v1/ade/enroll", IsMandatory: true, IsSupervised: true,
	}, time.Hour, nil)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	pool := f.h.MigrationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	owner := seedAuditStreamOwnerFreshness(ctx, t, f.h, "clock_timestamp()")
	auditor := seedAuditStreamOwnerFreshness(ctx, t, f.h, "clock_timestamp()")
	exec(`UPDATE access_assignments SET role='auditor',current_role_event_id=NULL WHERE user_id=$1`, auditor.UserID)
	sessions := auth.NewStore(f.pool)
	commands, materialiser, err := newMDMDestructiveRuntime(f.process, f.pool, sessions, f.factory)
	if err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	reads, _, err := newMDMDeviceRuntime(f.process, f.pool, sessions, limits)
	if err != nil {
		t.Fatal(err)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "test", Ready: databaseReadiness{pool: f.pool}, MDMDevices: reads, MDMDestructive: commands})
	if err != nil {
		t.Fatal(err)
	}
	f.mount(t, materialiser)
	const device = "fixture-return-options"
	enrolment, _ := seedMountedADEReturnEnrolment(ctx, t, f, device, "SERIAL")
	const name, canary = "Redeployment network", "synthetic-read-wifi-canary"
	profile, template, mixed, badDigest, malformed := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	wifi := func(id uuid.UUID, ssid string) []byte {
		return encodeADEReturnFixture(t, map[string]any{
			"PayloadType": "Configuration", "PayloadIdentifier": "example.test.wifi." + id.String(), "PayloadUUID": id.String(), "PayloadVersion": 1,
			"PayloadContent": []map[string]any{{"PayloadType": "com.apple.wifi.managed", "PayloadIdentifier": "example.test.wifi.payload", "PayloadUUID": uuid.NewString(), "PayloadVersion": 1, "SSID_STR": ssid, "EncryptionType": "None"}},
		})
	}
	goodRaw := wifi(profile, canary)
	templateRaw := bytes.ReplaceAll(wifi(template, canary), []byte(canary), []byte(canary+"&#123;&#123;serial_number&#125;&#125;"))
	for _, p := range []struct {
		id    uuid.UUID
		raw   []byte
		types []string
	}{
		{profile, goodRaw, []string{"com.apple.wifi.managed"}},
		{template, templateRaw, []string{"com.apple.wifi.managed"}},
		{mixed, wifi(mixed, canary), []string{"com.apple.wifi.managed", "com.apple.mdm"}},
		{badDigest, wifi(badDigest, canary), []string{"com.apple.wifi.managed"}},
		{malformed, []byte("not a plist"), []string{"com.apple.wifi.managed"}},
	} {
		exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,$2,$1,$3,$4,sha256(CASE WHEN $5 THEN ''::bytea ELSE $4 END),$6,'raw_upload')`, p.id, "example.test.wifi."+p.id.String(), name, p.raw, p.id == badDigest, p.types)
	}
	type action struct {
		Available    bool              `json:"available"`
		Reason       *string           `json:"reason"`
		WiFiProfiles []json.RawMessage `json:"wifiProfiles"`
	}
	read := func(session auth.Session, choices bool) action {
		t.Helper()
		tokenRaw, csrfRaw := sha256.Sum256([]byte("fixture-token-"+session.ID)), sha256.Sum256([]byte("fixture-csrf-"+session.ID))
		tokenDigest := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), tokenRaw[:]...))
		csrfDigest := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), csrfRaw[:]...))
		exec(`UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, session.ID, tokenDigest[:], csrfDigest[:])
		csrf := base64.RawURLEncoding.EncodeToString(csrfRaw[:])
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, f.process.PublicOrigin+"/api/v1/mdm/enrolments/"+enrolment.String(), nil)
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(tokenRaw[:]), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		if choices {
			r.Header.Set("Prefer", "return-to-service-choices")
		}
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("detail status %d, cache %q", w.Code, w.Header().Get("Cache-Control"))
		}
		for _, value := range []string{canary, "serial_number", base64.StdEncoding.EncodeToString(goodRaw), base64.StdEncoding.EncodeToString(templateRaw), template.String(), mixed.String(), badDigest.String(), malformed.String()} {
			if bytes.Contains(w.Body.Bytes(), []byte(value)) {
				t.Fatal("detail disclosed unqualified profile or raw material")
			}
		}
		var result struct{ Actions []json.RawMessage }
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		for _, raw := range result.Actions {
			var item struct{ Action string }
			if err := json.Unmarshal(raw, &item); err != nil {
				t.Fatal(err)
			}
			if item.Action == "return-to-service" {
				var value action
				if err := json.Unmarshal(raw, &value); err != nil {
					t.Fatal(err)
				}
				return value
			}
		}
		t.Fatal("detail is missing the Return to Service action")
		return action{}
	}
	if ordinary := read(owner, false); ordinary.Available || ordinary.WiFiProfiles != nil {
		t.Fatal("ordinary detail changed without opting into Return to Service choices")
	}
	got := read(owner, true)
	if !got.Available {
		t.Fatal("qualified ADE enrolment did not offer Return to Service")
	}
	if got.Reason != nil || len(got.WiFiProfiles) != 1 {
		t.Fatal("eligible action did not offer exactly one justified choice")
	}
	var choice map[string]string
	if err := json.Unmarshal(got.WiFiProfiles[0], &choice); err != nil || len(choice) != 2 || choice["id"] != profile.String() || choice["name"] != name {
		t.Fatal("eligible choice did not contain only its ID and name")
	}
	refused := func(session auth.Session, reason string) {
		t.Helper()
		item := read(session, true)
		if item.Available || item.Reason == nil || !strings.Contains(*item.Reason, reason) || item.WiFiProfiles != nil {
			t.Fatalf("detail did not withhold choices and give the expected %q refusal", reason)
		}
	}
	refused(auditor, "erase permission")
	exec(`UPDATE mdm_ade_profiles SET retired_at=clock_timestamp(),retired_by=$1 WHERE server_id='server' AND profile_uuid='profile'`, owner.UserID)
	refused(owner, "authorised re-enrolment path")
	exec(`UPDATE mdm_ade_profiles SET retired_at=NULL,retired_by=NULL WHERE server_id='server' AND profile_uuid='profile'`)
	exec(`UPDATE mdm_profiles SET archived_at=clock_timestamp() WHERE id=$1`, profile)
	refused(owner, "stored Wi-Fi profile")
	exec(`UPDATE mdm_device_os_observations SET observed_at=clock_timestamp()-interval '7 days' WHERE device_channel_id=$1`, device)
	refused(owner, "current OS version observation")
	exec(`UPDATE mdm_devices SET os_version='16.6' WHERE device_channel_id=$1`, device)
	refused(owner, "OS version does not support")
	var unchanged bool
	if err := pool.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM mdm_commands WHERE request_type='EraseDevice')
 AND NOT EXISTS (SELECT 1 FROM mdm_rts_successor_handoffs)
 AND NOT EXISTS (SELECT 1 FROM mdm_remote_operation_receipts)
 AND NOT EXISTS (SELECT 1 FROM audit_events WHERE event_type='mdm.destructive-command.requested')`).Scan(&unchanged); err != nil || !unchanged {
		t.Fatalf("detail read left destructive effects: %t, %v", unchanged, err)
	}
}
