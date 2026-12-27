package mdmcommandsuite

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"image/png"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

func TestMDMSettingsCommandsSignedDelivery(t *testing.T) {
	t.Parallel()
	// Use Apple's actual bit assignments, independently of the producer's lookup.
	const allowSettings, allowNetworkInformation = 2048, 32
	const both = allowSettings | allowNetworkInformation
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	ctx := t.Context()
	token, csrf := seedSettingsDeliveryOwner(t, h)
	signature, err := mdmboundary.NewSignatureVerifier(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	verifier := settingsDeliveryVerifier{signature, enrol.NewPostgresIdentityStore(pool)}
	checkIn := checkin.NewPostgresService(pool, nil)
	checkIn.RequireIssuedIdentity()
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test", Ready: mdmProfileOpenAPIReadiness{},
		MDM: &httpapi.MDMRoutesConfig{
			CheckIn: checkin.NewHandler(checkin.HandlerConfig{Verifier: verifier, Service: checkIn}),
			Connect: command.NewHandler(command.HandlerConfig{Verifier: verifier, Service: command.NewPostgresQueue(pool).WithRequireIssuedIdentity(true)}),
			SCEP:    http.NotFoundHandler(), // Issuance is seeded; no SCEP or APNs service runs.
		},
		MDMSettingsCommands: &httpapi.MDMSettingsCommandsRoutesConfig{
			Sessions: auth.NewStore(pool), Service: settings.NewService(pool, audit.NewPostgresAppender()), ExpectedOrigin: ownerEnrollmentTestOrigin,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(router)
	defer server.Close()
	post := func(t *testing.T, id uuid.UUID, item, key string, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := settingsCommandRequest(token, csrf, fmt.Sprintf(`{"command":"Settings","item":%q,"enabled":false}`, item), key)
		r.URL.Path = "/api/v1/mdm/enrolments/" + id.String() + "/settings-commands"
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("Owner POST %s: status=%d want=%d body=%s", item, w.Code, want, w.Body.String())
		}
		return w
	}
	readEnrolment := func(t *testing.T, device string, wantMask int) (id, generation uuid.UUID) {
		t.Helper()
		var mask int
		err := pool.QueryRow(t.Context(), `SELECT e.id,d.authentication_generation,r.rights_mask
			FROM mdm_enrolments e JOIN mdm_devices d USING (device_channel_id) JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id
			WHERE e.normalised_id=$1 AND e.enabled AND NOT e.checked_out AND e.enrolment_type='device'
			AND e.supervised IS NOT TRUE AND NOT e.ade AND d.platform='ios' AND d.model_family='iPhone' AND d.os_version='26.0'`, device).Scan(&id, &generation, &mask)
		if err != nil || mask != wantMask || generation == uuid.Nil {
			t.Fatalf("%s eligible enrolment: generation=%s persisted rights=%d want=%d err=%v", device, generation, mask, wantMask, err)
		}
		return id, generation
	}
	// TokenUpdate itself queues inventory and its durable wake. Compare the
	// state immediately around an Owner request, including coalesced wakes.
	takeEffects := func(t *testing.T) string {
		t.Helper()
		var effects string
		err := pool.QueryRow(t.Context(), `SELECT jsonb_build_object(
			'commands',(SELECT count(*) FROM mdm_commands),
			'queue',(SELECT count(*) FROM mdm_enrolment_queue),
			'push',(SELECT jsonb_agg(w ORDER BY enrolment_id) FROM mdm_push_dispatch w),
			'audit',(SELECT count(*) FROM audit_events),
			'outbox',(SELECT count(*) FROM outbox_events),
			'receipts',(SELECT count(*) FROM mdm_settings_command_receipts),
			'results',(SELECT count(*) FROM mdm_command_results))::text`).Scan(&effects)
		if err != nil {
			t.Fatal(err)
		}
		return effects
	}
	assertNoEffects := func(t *testing.T, before string) {
		t.Helper()
		if after := takeEffects(t); after != before {
			t.Fatalf("unexpected side effects: before=%s after=%s", before, after)
		}
	}

	const target, sibling = "settings-target", "settings-sibling"
	phone, _ := newSettingsDeliverySigner(t, h, server, both, nil)
	settingsDeliveryCheckin(t, phone, target)
	id, _ := readEnrolment(t, target, both)
	other, _ := newSettingsDeliverySigner(t, h, server, both, nil)
	settingsDeliveryCheckin(t, other, sibling)
	readEnrolment(t, sibling, both)

	for _, tc := range []struct {
		name string
		mask int
	}{
		{"missing-settings", allowNetworkInformation},
		{"missing-network-information", allowSettings},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer, _ := newSettingsDeliverySigner(t, h, server, tc.mask, nil)
			settingsDeliveryCheckin(t, signer, tc.name)
			denied, _ := readEnrolment(t, tc.name, tc.mask)
			for _, item := range []string{"DataRoaming", "PersonalHotspot"} {
				before := takeEffects(t)
				post(t, denied, item, uuid.NewString(), http.StatusBadRequest)
				assertNoEffects(t, before)
			}
		})
	}

	// Model an eligible enrolment with missing live evidence; leave its platform,
	// generation and enabled state alone so the rights join is the refusal point.
	removeLiveRights := func(t *testing.T, id uuid.UUID) {
		t.Helper()
		tag, err := h.MigrationPool().Exec(t.Context(), `DELETE FROM mdm_issued_access_rights WHERE enrolment_id=$1`, id)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("remove fixture live rights: rows=%d err=%v", tag.RowsAffected(), err)
		}
	}
	t.Run("rights-on-sibling-only", func(t *testing.T) {
		const device = "settings-no-live-rights"
		signer, _ := newSettingsDeliverySigner(t, h, server, allowSettings, nil)
		settingsDeliveryCheckin(t, signer, device)
		denied, _ := readEnrolment(t, device, allowSettings)
		removeLiveRights(t, denied)
		before := takeEffects(t)
		post(t, denied, "PersonalHotspot", uuid.NewString(), http.StatusConflict)
		assertNoEffects(t, before)
	})
	t.Run("rights-in-historical-generation", func(t *testing.T) {
		const device = "settings-historical"
		old, lineage := newSettingsDeliverySigner(t, h, server, both, nil)
		settingsDeliveryCheckin(t, old, device)
		denied, oldGeneration := readEnrolment(t, device, both)
		current, _ := newSettingsDeliverySigner(t, h, server, both, lineage)
		settingsDeliveryCheckin(t, current, device)
		currentID, currentGeneration := readEnrolment(t, device, both)
		if currentID != denied || currentGeneration == oldGeneration {
			t.Fatal("replacement Authenticate did not rotate the same enrolment's generation")
		}
		var archived int
		if err := pool.QueryRow(t.Context(), `SELECT rights_mask FROM mdm_issued_access_rights_archive WHERE enrolment_id=$1`, denied).Scan(&archived); err != nil || archived != both {
			t.Fatalf("archive rights=%d want=%d err=%v", archived, both, err)
		}
		removeLiveRights(t, denied)
		before := takeEffects(t)
		post(t, denied, "PersonalHotspot", uuid.NewString(), http.StatusConflict)
		assertNoEffects(t, before)
	})
	if t.Failed() {
		return // The denial subtests share the database; do not consume any unexpected work.
	}

	// Complete the ordinary inventory exchange so the Settings command must
	// be the next offer, without deleting or bypassing the real queue head.
	for _, fixture := range []struct {
		device string
		signer *protocol.Transport
	}{{target, phone}, {sibling, other}} {
		ackSettingsDeliveryInventory(t, fixture.signer, fixture.device, false)
	}
	readEnrolment(t, target, both)
	for _, item := range []string{"DataRoaming", "PersonalHotspot"} {
		key := uuid.NewString()
		queued := post(t, id, item, key, http.StatusAccepted)
		var receipt settings.Receipt
		if err := json.Unmarshal(queued.Body.Bytes(), &receipt); err != nil || receipt.EnrolmentID != id || receipt.CommandUUID == uuid.Nil || receipt.Command != "Settings" || receipt.Item == nil || *receipt.Item != item || receipt.State != "queued" {
			t.Fatalf("queued-intent receipt=%s err=%v", queued.Body.String(), err)
		}
		commandID := receipt.CommandUUID.String()
		var recorded bool
		digest := profileRemovalHTTPDigest("brewmdm.session-token/v1", token)
		if err := pool.QueryRow(ctx, `SELECT requested_by_user_id=(SELECT user_id FROM sessions WHERE token_digest=$2) AND request_authority='mdm.remote-operations' FROM mdm_commands WHERE command_uuid=$1`, commandID, digest[:]).Scan(&recorded); err != nil || !recorded {
			t.Fatalf("settings requester: %t %v", recorded, err)
		}
		assertState := func(wantState, wantResult string) {
			t.Helper()
			var state, result string
			err := pool.QueryRow(ctx, `SELECT state,coalesce(status,'') FROM mdm_enrolment_command_status WHERE enrolment_id=$1 AND command_uuid=$2`, id, commandID).Scan(&state, &result)
			if err != nil || state != wantState || result != wantResult {
				t.Fatalf("%s command: state=%s result=%q want state=%s result=%q err=%v", item, state, result, wantState, wantResult, err)
			}
		}
		assertState("queued", "")
		settingsDeliveryConnect(t, other, sibling, "Idle", "", http.StatusOK, true)
		settingsDeliveryConnect(t, other, target, "Idle", "", http.StatusBadRequest, true)
		wire := settingsDeliveryConnect(t, phone, target, "Idle", "", http.StatusOK, false)
		want := map[string]any{"CommandUUID": commandID, "Command": map[string]any{
			"RequestType": "Settings", "Settings": []any{map[string]any{"Item": item, "Enabled": false}},
		}}
		var offer map[string]any
		if err := plist.Unmarshal(wire, &offer); err != nil || !reflect.DeepEqual(offer, want) {
			t.Fatalf("signed Connect offer=%#v want=%#v err=%v", offer, want, err)
		}
		settingsDeliveryConnect(t, other, sibling, "Acknowledged", commandID, http.StatusOK, true)
		settingsDeliveryConnect(t, other, target, "Acknowledged", commandID, http.StatusBadRequest, true)
		assertState("in_flight", "")
		settingsDeliveryConnect(t, phone, target, "Acknowledged", commandID, http.StatusOK, true)
		assertState("acknowledged", "Acknowledged") // Protocol acknowledgement is not settings application/readback.
		before := takeEffects(t)
		replay := post(t, id, item, key, http.StatusAccepted)
		if !bytes.Equal(replay.Body.Bytes(), queued.Body.Bytes()) {
			t.Fatal("Owner replay did not return the original queued-intent receipt")
		}
		assertNoEffects(t, before)
		settingsDeliveryConnect(t, phone, target, "Idle", "", http.StatusOK, true)
	}
	// A non-Settings command rides the same signed queue under its own request
	// type, and its receipt names no item.
	const carrierURL = "https://carrier.example.test/esim"
	esim := settingsCommandRequest(token, csrf, fmt.Sprintf(`{"command":"RefreshCellularPlans","esimServerUrl":%q}`, carrierURL), uuid.NewString())
	esim.URL.Path = "/api/v1/mdm/enrolments/" + id.String() + "/settings-commands"
	esimResponse := httptest.NewRecorder()
	router.ServeHTTP(esimResponse, esim)
	var esimReceipt settings.Receipt
	if err := json.Unmarshal(esimResponse.Body.Bytes(), &esimReceipt); esimResponse.Code != http.StatusAccepted || err != nil || esimReceipt.Command != "RefreshCellularPlans" || esimReceipt.Item != nil {
		t.Fatalf("RefreshCellularPlans receipt=%d %s err=%v", esimResponse.Code, esimResponse.Body.String(), err)
	}
	esimID := esimReceipt.CommandUUID.String()
	wire := settingsDeliveryConnect(t, phone, target, "Idle", "", http.StatusOK, false)
	want := map[string]any{"CommandUUID": esimID, "Command": map[string]any{"RequestType": "RefreshCellularPlans", "eSIMServerURL": carrierURL}}
	var offer map[string]any
	if err := plist.Unmarshal(wire, &offer); err != nil || !reflect.DeepEqual(offer, want) {
		t.Fatalf("signed RefreshCellularPlans offer=%#v want=%#v err=%v", offer, want, err)
	}
	settingsDeliveryConnect(t, phone, target, "Acknowledged", esimID, http.StatusOK, true)
	var state string
	if err := pool.QueryRow(ctx, `SELECT state FROM mdm_enrolment_command_status WHERE enrolment_id=$1 AND command_uuid=$2`, id, esimID).Scan(&state); err != nil || state != "acknowledged" {
		t.Fatalf("RefreshCellularPlans state=%s err=%v", state, err)
	}

	t.Run("max-wallpaper", func(t *testing.T) {
		const device = "settings-supervised"
		signer, _ := newSettingsDeliverySigner(t, h, server, allowSettings, nil)
		settingsDeliveryCheckin(t, signer, device)
		ackSettingsDeliveryInventory(t, signer, device, true)
		var id uuid.UUID
		if err := pool.QueryRow(t.Context(), `SELECT e.id FROM mdm_enrolments e JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id
			WHERE e.normalised_id=$1 AND e.enabled AND NOT e.checked_out AND e.supervised AND r.rights_mask=$2`, device, allowSettings).Scan(&id); err != nil {
			t.Fatalf("signed inventory did not establish supervised Settings target: %v", err)
		}
		wallpaper := maxSettingsWallpaperPNG(t)
		postWallpaper := func(image []byte) *httptest.ResponseRecorder {
			t.Helper()
			body := fmt.Sprintf(`{"command":"Settings","item":"Wallpaper","image":%q,"screen":"both"}`, base64.StdEncoding.EncodeToString(image))
			r := settingsCommandRequest(token, csrf, body, uuid.NewString())
			r.URL.Path = "/api/v1/mdm/enrolments/" + id.String() + "/settings-commands"
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)
			return w
		}
		before := takeEffects(t)
		if response := postWallpaper(append(bytes.Clone(wallpaper), 0)); response.Code != http.StatusBadRequest {
			t.Fatalf("over-limit Wallpaper POST=%d", response.Code)
		}
		assertNoEffects(t, before)
		queued := postWallpaper(wallpaper)
		var receipt settings.Receipt
		if err := json.Unmarshal(queued.Body.Bytes(), &receipt); queued.Code != http.StatusAccepted || err != nil || receipt.EnrolmentID != id || receipt.CommandUUID == uuid.Nil || receipt.Command != "Settings" || receipt.Item == nil || *receipt.Item != "Wallpaper" || receipt.State != "queued" {
			t.Fatalf("maximum Wallpaper enqueue: status=%d receipt=%+v err=%v", queued.Code, receipt, err)
		}
		commandID := receipt.CommandUUID.String()
		wire := settingsDeliveryConnect(t, signer, device, "Idle", "", http.StatusOK, false)
		want := map[string]any{"CommandUUID": commandID, "Command": map[string]any{
			"RequestType": "Settings", "Settings": []any{map[string]any{"Item": "Wallpaper", "Image": wallpaper, "Where": uint64(3)}},
		}}
		var offer map[string]any
		if err := plist.Unmarshal(wire, &offer); err != nil || !reflect.DeepEqual(offer, want) {
			t.Fatalf("signed Wallpaper offer differs from the queued command or exact image bytes: wire bytes=%d err=%v", len(wire), err)
		}
		settingsDeliveryConnect(t, signer, device, "Acknowledged", commandID, http.StatusOK, true)
		var state, result string
		if err := pool.QueryRow(t.Context(), `SELECT state,status FROM mdm_enrolment_command_status WHERE enrolment_id=$1 AND command_uuid=$2`, id, commandID).Scan(&state, &result); err != nil || state != "acknowledged" || result != "Acknowledged" {
			t.Fatalf("Wallpaper state=%s result=%q err=%v", state, result, err)
		}
	})
}

// A legal private ancillary chunk makes a tiny PNG exactly the byte limit,
// without depending on image compressor output size or a checked-in blob.
func maxSettingsWallpaperPNG(t *testing.T) []byte {
	t.Helper()
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	const chunkOverhead = 12 // length, type and CRC fields
	picture := settingsWallpaperPNG(t)
	if limits.WallpaperImageBytes <= uint64(len(picture)+chunkOverhead) {
		t.Fatal("Wallpaper byte limit too small for the PNG fixture")
	}
	// #nosec G115 -- the strict limits reader caps Wallpaper bytes at 16 MiB.
	size := int(limits.WallpaperImageBytes)
	dataSize := size - len(picture) - chunkOverhead
	iend := len(picture) - chunkOverhead
	wire := append(make([]byte, 0, size), picture[:iend]...)
	wire = binary.BigEndian.AppendUint32(wire, uint32(dataSize)) // #nosec G115 -- dataSize is positive and less than 16 MiB.
	start := len(wire)
	wire = append(wire, "paDd"...)
	wire = append(wire, make([]byte, dataSize)...)
	wire = binary.BigEndian.AppendUint32(wire, crc32.ChecksumIEEE(wire[start:]))
	wire = append(wire, picture[iend:]...)
	if _, err := png.Decode(bytes.NewReader(wire)); err != nil || len(wire) != size {
		t.Fatalf("maximum Wallpaper fixture: bytes=%d want=%d err=%v", len(wire), size, err)
	}
	return wire
}

func ackSettingsDeliveryInventory(t *testing.T, signer *protocol.Transport, device string, supervised bool) {
	t.Helper()
	wire := settingsDeliveryConnect(t, signer, device, "Idle", "", http.StatusOK, false)
	var inventory struct {
		CommandUUID string
		Command     struct{ RequestType string }
	}
	if err := plist.Unmarshal(wire, &inventory); err != nil || inventory.Command.RequestType != "DeviceInformation" || inventory.CommandUUID == "" {
		t.Fatalf("expected first-enrolment inventory offer: err=%v", err)
	}
	settingsDeliveryPut(t, signer.DoReportResultsAndFetchNext, map[string]any{
		"UDID": device, "Status": "Acknowledged", "CommandUUID": inventory.CommandUUID,
		"QueryResponses": map[string]any{"IsSupervised": supervised},
	}, http.StatusOK, true)
}

func seedSettingsDeliveryOwner(t *testing.T, h *testdb.Harness) (token, csrf []byte) {
	t.Helper()
	actor, session := uuid.New(), uuid.New()
	token, csrf = bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x32}, 32)
	td, cd := profileRemovalHTTPDigest("brewmdm.session-token/v1", token), profileRemovalHTTPDigest("brewmdm.session-csrf/v1", csrf)
	pool := h.ApplicationPool()
	if _, err := pool.Exec(t.Context(), `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, session, actor, td[:], cd[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(t.Context(), t, pool, session)
	return token, csrf
}

// Mirror the daemon's signature + issued-identity ingress boundary without a CA
// or configuration secrets. The real services still enforce channel binding.
type settingsDeliveryVerifier struct {
	signature  *mdmboundary.SignatureVerifier
	identities *enrol.PostgresIdentityStore
}

func (v settingsDeliveryVerifier) VerifyRequest(r *http.Request, body []byte) (*x509.Certificate, error) {
	cert, err := v.signature.VerifyRequest(r, body)
	if err != nil {
		return nil, err
	}
	if err = v.identities.AuthorizeIssuedCertificate(r.Context(), cert); errors.Is(err, enrol.ErrIdentityRefused) {
		return nil, mdmboundary.ErrInvalidMDMSignature
	}
	return cert, err
}

func newSettingsDeliverySigner(t *testing.T, h *testdb.Harness, server *httptest.Server, mask int, lineage []byte) (*protocol.Transport, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serial := uuid.New()
	now := time.Now()
	template := &x509.Certificate{SerialNumber: new(big.Int).SetBytes(serial[:]), Subject: pkix.Name{CommonName: "synthetic iOS Settings fixture"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := h.ApplicationPool()
	if lineage == nil {
		challenge := sha256.Sum256(serial[:])
		lineage = challenge[:]
		if _, err := pool.Exec(t.Context(), `INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,$2,clock_timestamp())`, lineage, cert.NotAfter); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(t.Context(), `INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,$2)`, lineage, mask); err != nil {
			t.Fatal(err)
		}
	}
	digest := sha256.Sum256(der)
	if _, err := pool.Exec(t.Context(), `INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES($1,$2,$3)`, digest[:], der, cert.NotAfter); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, digest[:], lineage); err != nil {
		t.Fatal(err)
	}
	transport := protocol.NewTransport(protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) {
		return cert, key, nil
	}), protocol.WithMDMURLs(server.URL+mdmboundary.ConnectPath, server.URL+mdmboundary.CheckInPath), protocol.WithClient(server.Client()))
	return transport, lineage
}

func settingsDeliveryCheckin(t *testing.T, signer *protocol.Transport, device string) {
	t.Helper()
	const topic = "com.apple.mgmt.test"
	settingsDeliveryPut(t, signer.DoCheckIn, map[string]any{
		"MessageType": "Authenticate", "UDID": device, "Topic": topic, "ProductName": "iPhone16,2", "OSVersion": "26.0",
	}, http.StatusOK, true)
	settingsDeliveryPut(t, signer.DoCheckIn, map[string]any{
		"MessageType": "TokenUpdate", "UDID": device, "Topic": topic, "PushMagic": "synthetic-magic", "Token": bytes.Repeat([]byte{0x27}, 32),
	}, http.StatusOK, true)
}

func settingsDeliveryConnect(t *testing.T, signer *protocol.Transport, device, status, commandID string, wantStatus int, empty bool) []byte {
	t.Helper()
	body := map[string]any{"UDID": device, "Status": status}
	if commandID != "" {
		body["CommandUUID"] = commandID
	}
	return settingsDeliveryPut(t, signer.DoReportResultsAndFetchNext, body, wantStatus, empty)
}

func settingsDeliveryPut(t *testing.T, send func(context.Context, io.Reader) (*http.Response, error), fields map[string]any, wantStatus int, empty bool) []byte {
	t.Helper()
	raw, err := plist.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	response, err := send(ctx, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != wantStatus || empty != (len(body) == 0) {
		t.Fatalf("signed HTTP %v/%v: status=%d want=%d bytes=%d want empty=%t err=%v", fields["MessageType"], fields["Status"], response.StatusCode, wantStatus, len(body), empty, err)
	}
	return body
}
