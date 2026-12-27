package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type adeComposeReadiness struct{}

func (adeComposeReadiness) Ready(context.Context) error { return nil }

// Check the field on the wire: an unassigned record must omit it, not send null.
func assertADEComposeProfileNames(t *testing.T, wire []byte, wantCount int, wantName string) {
	t.Helper()
	var body struct {
		Device  map[string]json.RawMessage   `json:"device"`
		Devices []map[string]json.RawMessage `json:"devices"`
	}
	if json.Unmarshal(wire, &body) != nil {
		t.Fatal("invalid ADE capture for profile name assertion")
	}
	rows := body.Devices
	if body.Device != nil {
		rows = []map[string]json.RawMessage{body.Device}
	}
	if len(rows) != wantCount {
		t.Fatalf("profile name assertion got %d ADE records, want %d", len(rows), wantCount)
	}
	for i, row := range rows {
		field, present := row["profileName"]
		if wantName == "" {
			if present {
				t.Errorf("unassigned ADE record %d must omit profileName", i)
			}
			continue
		}
		var name string
		if !present || json.Unmarshal(field, &name) != nil || name != wantName {
			t.Errorf("assigned ADE record %d did not show its stored profile name", i)
		}
	}
}

// Exercise the actual application router, not the separately mounted ADE
// component router. Existing persisted fixtures are reader preconditions only;
// no new issuer, check-in or hardware acceptance is asserted here.
func TestADEApplicationRouterAndCapturedResponses(t *testing.T) {
	t.Parallel()
	f := newADEReadFixture(t)
	// Pin the synthetic Owner grant so the capture checks its exact ID on every run.
	f.exec(`UPDATE access_assignments SET id=$1 WHERE user_id=$2`, "33333333-3333-4333-8333-333333333333", f.session.UserID)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(f.h.ApplicationPool())
	devices, err := deviceread.NewService(f.h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewSHA1(uuid.NameSpaceURL, []byte("https://console.example.test/mdm/profile")).String()}, 10000)
	if err != nil {
		t.Fatal(err)
	}
	config := RouterConfig{ReleaseVersion: "ade-compose-proof", Ready: adeComposeReadiness{}, BrowserSessions: sessions, BrowserOrigin: "https://console.example.test",
		ADERead:    &ADEReadRoutesConfig{Sessions: sessions, Service: f.service, ExpectedOrigin: "https://console.example.test", Limits: limits},
		MDMDevices: &MDMDeviceRoutesConfig{Sessions: sessions, Service: devices, ExpectedOrigin: "https://console.example.test", ResponseBytes: limits.ResponseBytes, Limits: limits},
	}
	manualCalls := 0
	config.ADERead.ManualSync = func(ctx context.Context, session auth.Session) error {
		err := store.WithTx(ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			return auth.RequireOwnerSession(ctx, tx, session.UserID, session.ID)
		})
		if err == nil {
			manualCalls++
		}
		return err
	}
	router, err := NewRouter(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, body, deniedHeader string
		status                   int
	}{
		{"reject selectors", `{"server":"wrong"}`, "", http.StatusBadRequest},
		{"require CSRF", `{}`, "X-CSRF-Token", http.StatusUnauthorized},
		{"require same origin", `{}`, "Origin", http.StatusBadRequest},
		{"accept live owner", `{}`, "", http.StatusNoContent},
	} {
		req := mdmDeviceRouteRequest(http.MethodPost, adeManualSyncPath)
		req.Body = io.NopCloser(strings.NewReader(tc.body))
		req.ContentLength = int64(len(tc.body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://console.example.test")
		req.Header.Del(tc.deniedHeader)
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		if res.Code != tc.status {
			t.Fatalf("manual ADE sync %s = %d, want %d", tc.name, res.Code, tc.status)
		}
	}
	if manualCalls != 1 {
		t.Fatal("unexpected manual ADE sync admission")
	}
	tokenStatus := func(wantStatus int, mutate func(*http.Request)) map[string]json.RawMessage {
		t.Helper()
		req := mdmDeviceRouteRequest(http.MethodGet, adeTokenStatusPath)
		if mutate != nil {
			mutate(req)
		}
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		if res.Code != wantStatus {
			t.Fatalf("ADE token status = %d, want %d", res.Code, wantStatus)
		}
		if wantStatus != http.StatusOK {
			return nil
		}
		var body map[string]json.RawMessage
		var asOf time.Time
		if res.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(res.Body.Bytes(), &body) != nil || len(body) != 3 || body["betaCatalogue"] == nil || json.Unmarshal(body["asOf"], &asOf) != nil || asOf.IsZero() {
			t.Fatal("ADE token status did not expose only a dated, non-cacheable projection")
		}
		return body
	}
	absent := tokenStatus(http.StatusOK, nil)
	if string(absent["token"]) != "null" {
		t.Fatal("absent ADE token did not produce a null token")
	}
	var beta aderead.BetaCatalogue
	if json.Unmarshal(absent["betaCatalogue"], &beta) != nil || beta.Status != "unavailable" || beta.ObservedAt != nil || beta.LastAttemptAt != nil || len(beta.Programmes) != 0 {
		t.Fatal("absent ADE token did not produce an unavailable beta catalogue")
	}
	tokenStatus(http.StatusUnauthorized, func(req *http.Request) { req.Header.Del("X-CSRF-Token") })
	tokenStatus(http.StatusBadRequest, func(req *http.Request) { req.URL.RawQuery = "server=fixture" })
	var actualEnrolmentID string
	var actualOperationDate, actualIdentityExpiry time.Time
	capture := func(name, path string, status int) []byte {
		t.Helper()
		req := mdmDeviceRouteRequest(http.MethodGet, path)
		if path == "/api/v1/session" {
			req.Header.Del("X-CSRF-Token")
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		if response.Code != status {
			t.Fatalf("application GET %s=%d %s, want %d", path, response.Code, response.Body, status)
		}
		if response.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("missing no-store")
		}
		wire := append([]byte(nil), response.Body.Bytes()...)
		if name != "openapi.json" {
			assertADEApplicationCapture(t, name, wire, f.session.UserID, actualEnrolmentID, response.Header().Get(requestIDHeader), actualOperationDate, actualIdentityExpiry)
		}
		if dir := os.Getenv("ADE_COMPOSE_CAPTURE_DIR"); dir != "" {
			if !filepath.IsAbs(dir) {
				t.Fatal("capture directory must be absolute")
			}
			// #nosec G703 -- opt-in absolute capture directory from the test environment; fixed capture names.
			if err := os.WriteFile(filepath.Join(dir, name), wire, 0600); err != nil {
				t.Fatal(err)
			}
		}
		return wire
	}
	noToken := capture("no-token.json", "/api/v1/mdm/ade-devices", 200)
	var page aderead.Page
	if json.Unmarshal(noToken, &page) != nil || page.Status != "no-token" {
		t.Fatal("no-token contract lost")
	}
	capture("no-token-detail.json", "/api/v1/mdm/ade-devices/"+aderead.RecordID("ACTIVE"), 200)
	session := capture("session.json", "/api/v1/session", 200)
	var identity struct {
		Authenticated bool     `json:"authenticated"`
		Capabilities  []string `json:"capabilities"`
	}
	if json.Unmarshal(session, &identity) != nil || !identity.Authenticated {
		t.Fatal("real session route did not authenticate")
	}
	found := false
	for _, c := range identity.Capabilities {
		if c == "fleet.read" {
			found = true
		}
	}
	if !found {
		t.Fatal("persisted owner lacks FleetRead")
	}
	f.register()
	readTokenSync := func() aderead.Sync {
		t.Helper()
		var registeredExpiry, expiresAt time.Time
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT expires_at FROM mdm_instance_credentials WHERE credential_kind='ade-token'`).Scan(&registeredExpiry); err != nil {
			t.Fatal(err)
		}
		var token, syncFields map[string]json.RawMessage
		var sync aderead.Sync
		body := tokenStatus(http.StatusOK, nil)
		if json.Unmarshal(body["token"], &token) != nil || len(token) != 4 || string(token["serverName"]) != `"fixture"` || json.Unmarshal(token["expiresAt"], &expiresAt) != nil || !expiresAt.Equal(registeredExpiry) {
			t.Fatal("ADE token status did not project only the name, recorded expiry, shared expiry window and sync observation")
		}
		if string(token["expiryWindow"]) != `"7d"` {
			t.Fatal("the one-hour fixture token was not in the shared seven-day expiry window")
		}
		if json.Unmarshal(token["sync"], &syncFields) != nil || len(syncFields) != 3 || syncFields["startedAt"] == nil || syncFields["completedAt"] == nil || json.Unmarshal(token["sync"], &sync) != nil {
			t.Fatal("ADE token sync did not project only the status and receipt timestamps")
		}
		return sync
	}
	setup := readTokenSync()
	empty := capture("empty.json", "/api/v1/mdm/ade-devices", 200)
	if json.Unmarshal(empty, &page) != nil || page.Status != "observed" || len(page.Devices) != 0 {
		t.Fatal("registered empty became no-token")
	}
	// Register writes a completed full receipt even with no assigned devices.
	if setup.Status != "current" || setup.Status != page.Sync.Status || setup.StartedAt == nil || page.Sync.StartedAt == nil || !setup.StartedAt.Equal(*page.Sync.StartedAt) || setup.CompletedAt == nil || page.Sync.CompletedAt == nil || !setup.CompletedAt.Equal(*page.Sync.CompletedAt) {
		t.Fatal("ADE token status and the device list did not report the same completed receipt")
	}
	f.register("ACTIVE", "UNKNOWN", "DELETED")
	enrolment, signer := f.lineage("ACTIVE", "private-compose-channel", "active")
	actualEnrolmentID = enrolment.String()
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT expires_at FROM mdm_scep_identities WHERE certificate_sha256=$1`, signer[:]).Scan(&actualIdentityExpiry); err != nil {
		t.Fatal(err)
	}
	f.lineage("ACTIVE", "private-compose-channel", "reserved")
	endpoint, observation := uuid.MustParse("11111111-1111-4111-8111-111111111111"), uuid.New()
	f.exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'Lab Mac','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, f.session.UserID)
	f.exec(`INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) VALUES($1,$2,clock_timestamp(),clock_timestamp(),$3,'{"hardware":{"serialNumber":"ACTIVE","modelIdentifier":"Macmini9,1"},"operatingSystem":{"name":"macOS","version":"27.0"}}')`, observation, endpoint, bytes.Repeat([]byte{0x46}, 32))
	f.exec(`INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,clock_timestamp(),clock_timestamp())`, endpoint, observation)
	list := capture("list.json", "/api/v1/mdm/ade-devices", 200)
	if json.Unmarshal(list, &page) != nil || len(page.Devices) != 3 || page.Devices[0].Enrollment.Active == nil || page.Devices[0].Enrollment.Pending == nil || page.Devices[0].Enrollment.Active.Agent.DeviceID == nil || *page.Devices[0].Enrollment.Active.Agent.DeviceID != endpoint.String() {
		t.Fatalf("actual application ADE attribution=%s", list)
	}
	// The stored profile is assigned to all three list rows, including those
	// whose enrolment lineage is unknown. All four reads share that projection.
	assertADEComposeProfileNames(t, list, 3, "Fixture")
	assertADEComposeProfileNames(t, capture("detail.json", "/api/v1/mdm/ade-devices/"+aderead.RecordID("ACTIVE"), 200), 1, "Fixture")
	assertADEComposeProfileNames(t, capture("enrolment.json", "/api/v1/mdm/enrolments/"+enrolment.String()+"/ade", 200), 1, "Fixture")
	assertADEComposeProfileNames(t, capture("endpoint.json", "/api/v1/devices/"+endpoint.String()+"/ade", 200), 1, "Fixture")
	capture("enrolment-detail.json", "/api/v1/mdm/enrolments/"+enrolment.String(), 200)

	syncTx, err := f.sync.BeginSync(f.ctx, adesync.Binding{ServerID: "read-server", CredentialVersion: f.version})
	if err != nil {
		t.Fatal(err)
	}
	op, at := ade.OperationType("deleted"), time.Now().UTC()
	actualOperationDate = at
	if err = syncTx.Apply(f.ctx, []ade.Device{{SerialNumber: "ACTIVE", OpType: &op, OpDate: &at}, {SerialNumber: "DELETED", OpType: &op, OpDate: &at}}, at); err != nil {
		t.Fatal(err)
	}
	if err = syncTx.Commit(f.ctx, adesync.Cursor{Value: "compose-deletion", ObservedAt: at}); err != nil {
		t.Fatal(err)
	}
	syncTx.Close(f.ctx)
	f.observe(true) // Positive deletion remains, mere reset absence is unknown.
	deleted := capture("deleted-active.json", "/api/v1/mdm/ade-devices", 200)
	assertADEComposeProfileNames(t, deleted, 3, "")
	if json.Unmarshal(deleted, &page) != nil || page.Devices[0].AssignmentState != "no-longer-assigned" || page.Devices[0].Enrollment.Active == nil || page.Devices[0].Enrollment.Pending != nil {
		t.Fatalf("deletion retired active or retained eligible pending=%s", deleted)
	}
	for _, d := range page.Devices {
		if d.Serial == "UNKNOWN" && d.AssignmentState != "unknown" {
			t.Fatal("reset absence became a tombstone")
		}
	}
	document := capture("openapi.json", "/api/v1/openapi.json", 200)
	var spec struct {
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if json.Unmarshal(document, &spec) != nil {
		t.Fatal("invalid application OpenAPI")
	}
	for _, path := range []string{adeManualSyncPath, adeTokenStatusPath, "/api/v1/mdm/ade-devices", "/api/v1/mdm/ade-devices/{recordId}", "/api/v1/mdm/enrolments/{enrolmentId}/ade", "/api/v1/devices/{deviceId}/ade"} {
		if _, ok := spec.Paths[path]; !ok {
			t.Fatalf("missing application OpenAPI path %s", path)
		}
	}
	if _, err = f.h.MigrationPool().Exec(f.ctx, `ALTER TABLE mdm_ade_sync_state RENAME TO fixture_compose_unavailable`); err != nil {
		t.Fatal(err)
	}
	capture("unavailable.json", "/api/v1/mdm/ade-devices", 503)
	// A failed inventory/sync read must not take the token metadata down or
	// say there was never a successful sync.
	setup = readTokenSync()
	if setup.Status != "unavailable" || setup.StartedAt != nil || setup.CompletedAt != nil {
		t.Fatal("ADE token status did not report an unavailable sync without receipt times")
	}
}
