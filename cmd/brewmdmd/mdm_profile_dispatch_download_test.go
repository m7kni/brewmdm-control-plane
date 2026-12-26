package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

func TestPersonalisedMDMProfileDispatchDownload(t *testing.T) {
	testMDMCompositionSCEPAndCommandLoop(t, provePersonalisedMDMProfileDispatchDownload)
}

func provePersonalisedMDMProfileDispatchDownload(t *testing.T, enrolment uuid.UUID, _, hierarchy string, compose func(config.Config) *httpapi.MDMRoutesConfig, transportFor func(string) *protocol.Transport, _ func(), pool *pgxpool.Pool) {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := pool.Exec(ctx, query, args...)
		must(err)
	}
	const origin = "https://console.example.test"
	// Open the same synthetic instance envelope as the serving device handler.
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x42}, 32)})
	must(err)
	var instance string
	must(pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance))
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	must(err)
	admin, auditor, scoped := uuid.New(), uuid.New(), uuid.New()
	exec(insertFixtureAssignment, admin, "admin")
	exec(insertFixtureAssignment, auditor, "auditor")
	// Admin is fleet-only. Keep both download capabilities on a custom
	// assignment so only its empty limit excludes this device.
	exec(`INSERT INTO users(id,state) VALUES ($1,'active')`, scoped)
	exec(`WITH reader AS (
		INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at)
		VALUES (gen_random_uuid(),'Fixture profile reader',1,$2,now(),$2,now()) RETURNING id
	), capabilities AS (
		INSERT INTO custom_role_capabilities(role_id,capability)
		SELECT id,unnest(ARRAY['fleet.read','operations.read','device-secrets.reveal']) FROM reader
	) INSERT INTO access_assignments(user_id,role,role_source,custom_role_id,limited,set_by_user_id,set_at)
	SELECT $1,'custom','local',id,true,$2,now() FROM reader`, scoped, admin)
	seedSession := func(user uuid.UUID) (uuid.UUID, auth.SessionCredentials) {
		t.Helper()
		id := uuid.New()
		credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
		must(err)
		digest := func(domain string, value []byte) []byte {
			sum := sha256.Sum256(append(append([]byte(domain), 0), value...))
			return sum[:]
		}
		exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at)
VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`,
			id, user, digest("brewmdm.session-token/v1", credentials.SessionToken), digest("brewmdm.session-csrf/v1", credentials.CSRFToken))
		testdb.SignIn(ctx, t, pool, id)
		return id, credentials
	}
	session, adminCredentials := seedSession(admin)
	_, auditorCredentials := seedSession(auditor)
	_, scopedCredentials := seedSession(scoped)
	console, _, err := newMDMConsoleRuntime(config.Config{PublicOrigin: origin, MDM: &config.MDMConfig{}}, pool, manager, auth.NewStore(pool), nil)
	must(err)
	consoleRouter := chi.NewRouter()
	must(httpapi.MountMDMProfileRoutes(consoleRouter, *console))

	const channel = "lab-device"
	const first = "synthetic-first-value"
	const second = "synthetic-second-value"
	const identifier = "com.example.fixture-protected"
	const display = "Fixture Wi-Fi"
	profile, delivery, command, queue := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	profileTemplate, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier,
		"PayloadUUID": uuid.NewString(), "PayloadDisplayName": display,
		"PayloadContent": []map[string]any{{
			"PayloadType": "com.apple.wifi.managed", "PayloadVersion": 1, "PayloadIdentifier": identifier + ".wifi",
			"PayloadUUID": uuid.NewString(), "SSID_STR": "Fixture network", "EncryptionType": "WPA", "Password": "{{serial_number}}",
		}},
	})
	must(err)
	commandUUID := uuid.NewString()
	commandTemplate, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": "InstallProfile", "Payload": profileTemplate}})
	must(err)
	exec(`UPDATE mdm_devices SET serial_number=$2 WHERE device_channel_id=$1`, channel, first)
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)
VALUES($1,$2,$3,$4,$5,sha256($5),ARRAY['com.apple.wifi.managed'],'raw_upload')`, profile, identifier, uuid.New(), display, profileTemplate)
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstallProfile',$3,clock_timestamp()+interval '1 hour')`, command, commandUUID, commandTemplate)
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)
SELECT $1,$2,$3,coalesce(max(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, queue, enrolment, command)
	exec(`INSERT INTO mdm_profile_deliveries(id,profile_id,enrolment_id,command_uuid,source) VALUES($1,$2,$3,$4,'raw_upload')`, delivery, profile, enrolment, commandUUID)

	deviceRouter := chi.NewRouter()
	must(httpapi.MountMDMRoutes(deviceRouter, *compose(config.Config{MDM: &config.MDMConfig{SCEPCASecretReference: hierarchy, SCEPCASecretVersion: "1"}})))
	device := httptest.NewServer(deviceRouter)
	defer device.Close()
	transport := transportFor(device.URL)
	poll := func(status, id string) []byte {
		t.Helper()
		message := map[string]any{"UDID": channel, "Status": status}
		if id != "" {
			message["CommandUUID"] = id
		}
		body, err := plist.Marshal(message)
		must(err)
		response, err := transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(body))
		must(err)
		defer func() { _ = response.Body.Close() }()
		wire, err := io.ReadAll(response.Body)
		must(err)
		if response.StatusCode != http.StatusOK {
			t.Fatalf("signed device poll: HTTP %d", response.StatusCode)
		}
		return wire
	}
	payload := func(wire []byte, value string) []byte {
		t.Helper()
		var received struct {
			CommandUUID string
			Command     struct {
				RequestType string
				Payload     []byte
			}
		}
		var installed struct {
			PayloadIdentifier string
			PayloadContent    []struct{ Password string }
		}
		if plist.Unmarshal(wire, &received) != nil || received.CommandUUID != commandUUID || received.Command.RequestType != "InstallProfile" ||
			plist.Unmarshal(received.Command.Payload, &installed) != nil || installed.PayloadIdentifier != identifier ||
			len(installed.PayloadContent) != 1 || installed.PayloadContent[0].Password != value {
			t.Fatal("signed device poll did not receive the expected personalised InstallProfile bytes")
		}
		return received.Command.Payload
	}
	get := func(path string, credentials auth.SessionCredentials) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
		csrf := base64.RawURLEncoding.EncodeToString(credentials.CSRFToken)
		req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(credentials.SessionToken), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		req.Header.Set("X-CSRF-Token", csrf)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		res := httptest.NewRecorder()
		consoleRouter.ServeHTTP(res, req)
		return res
	}
	list := "/api/v1/mdm/profiles/enrolments/" + enrolment.String()
	path := list + "/deliveries/" + delivery.String() + "/mobileconfig"
	refused := func(path string, credentials auth.SessionCredentials) {
		t.Helper()
		res := get(path, credentials)
		if res.Code != http.StatusNotFound || res.Header().Get("Content-Disposition") != "" || bytes.Contains(res.Body.Bytes(), []byte(first)) || bytes.Contains(res.Body.Bytes(), []byte(second)) {
			t.Fatalf("profile refusal: HTTP %d, want 404 without attachment or values", res.Code)
		}
	}
	download := func(want []byte) {
		t.Helper()
		res := get(path, adminCredentials)
		if res.Code != http.StatusOK {
			t.Fatalf("personalised dispatch download: HTTP %d, want 200", res.Code)
		}
		if !bytes.Equal(res.Body.Bytes(), want) || res.Header().Get("Content-Disposition") != `attachment; filename="profile-Fixture-Wi-Fi.mobileconfig"` ||
			res.Header().Get("Content-Type") != "application/x-apple-aspen-config" || res.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("download was not the exact, uncacheable device attachment")
		}
	}
	listed := func(credentials auth.SessionCredentials, want bool) {
		t.Helper()
		res := get(list, credentials)
		var result struct {
			Deliveries []struct {
				ID                uuid.UUID `json:"id"`
				DownloadAvailable bool      `json:"downloadAvailable"`
			} `json:"deliveries"`
		}
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &result) != nil || bytes.Contains(res.Body.Bytes(), []byte(first)) || bytes.Contains(res.Body.Bytes(), []byte(second)) {
			t.Fatal("delivery list did not return the safe projection")
		}
		for _, row := range result.Deliveries {
			if row.ID == delivery && row.DownloadAvailable == want {
				return
			}
		}
		t.Errorf("delivery list did not report downloadAvailable=%t", want)
	}
	refused(path, adminCredentials)
	wire := poll("Idle", "")
	download(payload(wire, first))
	listed(adminCredentials, true)
	listed(auditorCredentials, false)
	refused(path, auditorCredentials)
	refused(path, scopedCredentials)
	refused("/api/v1/mdm/profiles/revisions/"+profile.String()+"/mobileconfig", adminCredentials)

	exec(`UPDATE mdm_devices SET serial_number=$2 WHERE device_channel_id=$1`, channel, second)
	if !bytes.Equal(wire, poll("Idle", "")) {
		t.Fatal("in-flight replay changed the sent command after a target value changed")
	}
	if len(poll("NotNow", commandUUID)) != 0 {
		t.Fatal("NotNow did not end the device session")
	}
	download(payload(poll("Idle", ""), second))
	if len(poll("Acknowledged", commandUUID)) != 0 {
		t.Fatal("acknowledgement did not end the empty session")
	}
	var sent int
	var sealed, unchanged bool
	must(pool.QueryRow(ctx, `SELECT count(*),coalesce(bool_and(f.dek_generation=1 AND f.aad_version=1
AND octet_length(f.ciphertext)>0 AND position($2::bytea in f.ciphertext)=0 AND position($3::bytea in f.ciphertext)=0),false),
(SELECT raw_payload=$4 FROM mdm_commands WHERE id=$5) FROM mdm_profile_dispatch_files f WHERE f.queue_id=$1`, queue, []byte(first), []byte(second), commandTemplate, command).Scan(&sent, &sealed, &unchanged))
	if sent != 2 || !sealed || !unchanged {
		t.Fatal("expected one sealed file per send attempt and an unchanged command template")
	}
	var events int
	var attributed bool
	must(pool.QueryRow(ctx, `SELECT count(*),coalesce(bool_and(actor_user_id=$1 AND data=jsonb_build_object('schemaVersion',1,'source','delivery','signed',false,
'profileId',$2::uuid,'enrolmentId',$3::uuid,'deliveryId',$4::uuid,'sessionId',$5::uuid)),false)
FROM audit_events WHERE event_type='mdm.profile.downloaded' AND subject_id=$2`, admin, profile, enrolment, delivery, session).Scan(&events, &attributed))
	if events != 2 || !attributed {
		t.Fatal("expected only the two committed downloads in audit, attributed with metadata and no profile values")
	}
}
