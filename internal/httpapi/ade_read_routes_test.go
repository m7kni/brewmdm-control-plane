package httpapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type adeReadFixture struct {
	t        *testing.T
	ctx      context.Context
	h        *testdb.Harness
	router   chi.Router
	session  auth.Session
	service  *aderead.Service
	version  string
	sync     *adesync.PostgresStore
	syncBody string
}

func newADEReadFixture(t *testing.T) *adeReadFixture {
	t.Helper()
	return newADEReadFixtureWithPageItems(t, 0)
}

func newADEReadFixtureWithPageItems(t *testing.T, pageItems uint64) *adeReadFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)
	f := &adeReadFixture{t: t, ctx: ctx, h: startLedgerSchemaHarness(t)}
	user, sid := uuid.New(), uuid.New()
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{0x41}, 32))
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x42}, 32))
	f.exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user)
	f.exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sid, user, token[:], csrf[:])
	testdb.SignIn(ctx, t, f.h.MigrationPool(), sid)
	f.session = auth.Session{ID: sid.String(), UserID: user.String(), Scope: authz.GeneralSession}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	if pageItems != 0 {
		limits.PageItems = pageItems
	}
	age, err := osAssignmentAge()
	if err != nil {
		t.Fatal(err)
	}
	f.service, err = aderead.NewService(f.h.ApplicationPool(), limits, 10000, age)
	if err != nil {
		t.Fatal(err)
	}
	f.router = chi.NewRouter()
	if err = MountADEReadRoutes(f.router, ADEReadRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: f.service, ExpectedOrigin: "https://console.example.test", Limits: limits}); err != nil {
		t.Fatal(err)
	}
	return f
}
func osAssignmentAge() (time.Duration, error) {
	raw, err := os.ReadFile("../mdm/adesync/ade-bridge-limits.v1.json")
	if err != nil {
		return 0, err
	}
	var bounds struct {
		Age int `json:"assignmentObservationAgeSeconds"`
	}
	if json.Unmarshal(raw, &bounds) != nil || bounds.Age <= 0 {
		return 0, aderead.ErrInvalid
	}
	return time.Duration(bounds.Age) * time.Second, nil
}

func (f *adeReadFixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, sql, args...); err != nil {
		f.t.Fatal(err)
	}
}
func (f *adeReadFixture) get(path string) *httptest.ResponseRecorder {
	f.t.Helper()
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, mdmDeviceRouteRequest(http.MethodGet, path))
	return w
}
func (f *adeReadFixture) page(path string) aderead.Page {
	f.t.Helper()
	w := f.get(path)
	var p aderead.Page
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &p) != nil {
		f.t.Fatalf("GET %s = %d %s", path, w.Code, w.Body)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		f.t.Fatal("missing no-store")
	}
	return p
}
func (f *adeReadFixture) device(serial string) aderead.Device {
	f.t.Helper()
	w := f.get("/api/v1/mdm/ade-devices/" + aderead.RecordID(serial))
	var d aderead.Detail
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &d) != nil || d.Device == nil {
		f.t.Fatalf("detail %s = %d %s", serial, w.Code, w.Body)
	}
	return *d.Device
}

type adeReadWire func(*http.Request) (*http.Response, error)

func (w adeReadWire) RoundTrip(r *http.Request) (*http.Response, error) { return w(r) }

// The only mock is the network process edge. Custody import, assignment and sync
// use actual implementations, canonical schema and the real application role.
func (f *adeReadFixture) register(serials ...string) {
	f.t.Helper()
	var instance string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		f.t.Fatal(err)
	}
	wrapping := sha256.Sum256([]byte("ADE read synthetic wrapping material"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping[:]})
	if err != nil {
		f.t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(f.h.ApplicationPool()), keys, rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	if err = manager.Prepare(f.ctx); err != nil {
		f.t.Fatal(err)
	}
	factory, err := brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		f.t.Fatal(err)
	}
	preparation, err := ade.NewCredentialPreparation(f.h.ApplicationPool(), factory, instance)
	if err != nil {
		f.t.Fatal(err)
	}
	custody, err := ade.NewPreparedTokenCustody(f.h.ApplicationPool(), preparation)
	if err != nil {
		f.t.Fatal(err)
	}
	transport := adeReadWire(func(r *http.Request) (*http.Response, error) {
		body := ""
		switch r.URL.Path {
		case "/session":
			body = `{"auth_session_token":"synthetic"}`
		case "/account":
			body = `{"server_uuid":"read-server","server_name":"fixture","admin_id":"fixture"}`
		case "/devices/sync":
			if f.syncBody == "" {
				f.t.Fatal("unexpected sync request")
			}
			body = strings.ReplaceAll(f.syncBody, "FIXTURE_TIME", time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano))
		case "/profile/devices":
			states := map[string]string{}
			for _, serial := range serials {
				states[serial] = "SUCCESS"
			}
			b, e := json.Marshal(map[string]any{"profile_uuid": "profile", "devices": states})
			if e != nil {
				f.t.Fatal(e)
			}
			body = string(b)
		default:
			f.t.Fatalf("unexpected network edge %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	config := ade.ClientConfig{UserAgent: "BrewMDM offline ADE read qualification", Transport: transport}
	token, err := json.Marshal(map[string]string{"consumer_key": "synthetic", "consumer_secret": "synthetic", "access_token": "synthetic", "access_secret": "synthetic", "access_token_expiry": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	if err != nil {
		f.t.Fatal(err)
	}
	defer clear(token)
	if err = custody.Import(f.ctx, token, "", config); err != nil {
		f.t.Fatal(err)
	}
	coordinates, err := custody.Coordinates(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	f.version = coordinates.Version
	client, err := ade.NewClient(config, custody)
	if err != nil {
		f.t.Fatal(err)
	}
	defer client.ClearCredential()
	if err = client.BindCredential(f.ctx, coordinates); err != nil {
		f.t.Fatal(err)
	}
	f.sync, err = adesync.NewPostgresStore(f.h.ApplicationPool())
	if err != nil {
		f.t.Fatal(err)
	}
	f.observe(true, serials...)
	binding := adesync.Binding{ServerID: "read-server", CredentialVersion: f.version}
	if err = f.sync.PutDefinedProfile(f.ctx, binding, "profile", adesync.Target{Platform: "macos", Major: 27}, ade.ProfileDefinition{ProfileName: "Fixture"}); err != nil {
		f.t.Fatal(err)
	}
	service, err := adesync.New(client, f.sync, binding, "https://console.example.test")
	if err != nil {
		f.t.Fatal(err)
	}
	if len(serials) > 0 {
		if _, err = service.Assign(f.ctx, "profile", serials); err != nil {
			f.t.Fatal(err)
		}
	}
	f.observe(true, serials...)
	if f.syncBody != "" {
		if err := service.Sync(f.ctx); err != nil {
			f.t.Fatal(err)
		}
	}
}
func (f *adeReadFixture) observe(full bool, serials ...string) {
	f.t.Helper()
	tx, err := f.sync.BeginSync(f.ctx, adesync.Binding{ServerID: "read-server", CredentialVersion: f.version})
	if err != nil {
		f.t.Fatal(err)
	}
	defer tx.Close(f.ctx)
	if full {
		if err = tx.Reset(f.ctx); err != nil {
			f.t.Fatal(err)
		}
	}
	profile, status, model := "profile", ade.ProfileStatus("assigned"), "Mac mini"
	assigned := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)
	devices := []ade.Device{}
	for _, serial := range serials {
		devices = append(devices, ade.Device{SerialNumber: serial, Model: &model, ProfileUUID: &profile, ProfileStatus: &status, DeviceAssignedDate: &assigned})
	}
	if err = tx.Apply(f.ctx, devices, time.Now()); err != nil {
		f.t.Fatal(err)
	}
	if err = tx.Commit(f.ctx, adesync.Cursor{Value: "fixture", ObservedAt: time.Now()}); err != nil {
		f.t.Fatal(err)
	}
}

// observeReplacedProfileRemoval commits an incremental sync page in which Apple
// reports the previously assigned profile as removed beside the current
// assignment (BMC-0556).
func (f *adeReadFixture) observeReplacedProfileRemoval(serial string) {
	f.t.Helper()
	tx, err := f.sync.BeginSync(f.ctx, adesync.Binding{ServerID: "read-server", CredentialVersion: f.version})
	if err != nil {
		f.t.Fatal(err)
	}
	defer tx.Close(f.ctx)
	old, current, removed, assigned := "replaced-profile", "profile", ade.ProfileStatus("removed"), ade.ProfileStatus("assigned")
	until := time.Now()
	if err = tx.Apply(f.ctx, []ade.Device{{SerialNumber: serial, ProfileUUID: &old, ProfileStatus: &removed}, {SerialNumber: serial, ProfileUUID: &current, ProfileStatus: &assigned}}, until); err != nil {
		f.t.Fatal(err)
	}
	if err = tx.Commit(f.ctx, adesync.Cursor{Value: "fixture-replaced", ObservedAt: until}); err != nil {
		f.t.Fatal(err)
	}
}

func TestADEReadHTTPFilteredList(t *testing.T) {
	t.Parallel()
	f := newADEReadFixtureWithPageItems(t, 2)
	const base = "/api/v1/mdm/ade-devices"
	const filtered = base + "?view=filtered"
	read := func(path, status string, count *int, want ...string) *string {
		t.Helper()
		w := f.get(path)
		var p aderead.Page
		var wire map[string]json.RawMessage
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &p) != nil || json.Unmarshal(w.Body.Bytes(), &wire) != nil {
			t.Fatalf("GET %s = %d %s", path, w.Code, w.Body)
		}
		expected, err := json.Marshal(count)
		if err != nil || p.Status != status || !bytes.Equal(wire["fleetNoProfileCount"], expected) {
			t.Fatalf("GET %s status=%s count=%s want %s/%s", path, p.Status, wire["fleetNoProfileCount"], status, expected)
		}
		var serials []string
		for _, d := range p.Devices {
			serials = append(serials, d.Serial)
		}
		if !slices.Equal(serials, want) {
			t.Fatalf("GET %s = %v want %v", path, serials, want)
		}
		return p.NextCursor
	}
	read(filtered, "no-token", nil)
	f.register("A-FIRST", "C-TARGET", "E-TARGET", "F-MODEL")
	zero, two := 0, 2
	read(filtered+"&model=no-matching-model", "observed", &zero)
	f.lineage("C-TARGET", "fixture-pending-channel", "reserved")
	f.lineage("E-TARGET", "fixture-target-channel", "active")
	f.lineage("E-TARGET", "fixture-target-channel", "reserved")
	f.exec(`INSERT INTO mdm_ade_sync_state(server_id,credential_version) VALUES('other-server','other-version')`)
	f.exec(`INSERT INTO mdm_ade_devices(server_id,serial_number,document,effective_second,effective_nanosecond,deleted) VALUES('other-server','FOREIGN','{"serial_number":"FOREIGN"}',0,0,false)`)
	f.exec(`UPDATE mdm_ade_devices SET document=document || '{"model":"MacBook Pro"}' WHERE server_id='read-server' AND serial_number LIKE '%-TARGET'`)
	f.exec(`INSERT INTO mdm_ade_device_operations(server_id,serial_number,op_type,op_date,document) VALUES('read-server','B-RETIRED','deleted','2026-10-21T12:00:00Z','{"serial_number":"B-RETIRED","op_type":"deleted","op_date":"2026-10-21T12:00:00Z","profile_uuid":"profile","profile_status":"removed"}')`)
	f.exec(`UPDATE mdm_ade_devices SET document=document || '{"model":"Target model"}' WHERE server_id='read-server' AND serial_number='F-MODEL'`)
	f.exec(`INSERT INTO mdm_ade_devices(server_id,serial_number,document,effective_second,effective_nanosecond,deleted) VALUES('read-server','D-TARGET','{"serial_number":"D-TARGET","model":"MacBook Pro","profile_uuid":""}',0,0,false)`)
	unfiltered := f.page(base)
	if len(unfiltered.Devices) != 2 || unfiltered.Devices[0].Serial != "A-FIRST" || unfiltered.Devices[1].Serial != "B-RETIRED" || unfiltered.NextCursor == nil {
		t.Fatalf("unfiltered first page=%+v", unfiltered)
	}
	serial := filtered + "&serial=+tArGeT+"
	cursor := read(serial, "observed", &two, "C-TARGET", "D-TARGET")
	if cursor == nil || *cursor != aderead.RecordID("D-TARGET") {
		t.Fatalf("first filtered cursor=%v", cursor)
	}
	if read(serial+"&cursor="+*cursor, "observed", &two, "E-TARGET") != nil {
		t.Fatal("extra continuation after last match")
	}
	awaiting := serial + "&assignment=assigned&enrolment=awaiting&model=MacBook+Pro"
	read(awaiting+"&profile=profile%3Aprofile", "observed", &two, "C-TARGET")
	read(serial+"&enrolment=enrolled", "observed", &two, "E-TARGET")
	read(awaiting+"&profile=none", "observed", &two, "D-TARGET")
	read(awaiting+"&profile=profile%3AProfile", "observed", &two)
	read(serial+"&model=MacBook", "observed", &two)
	read(filtered+"&profile=none", "observed", &two, "B-RETIRED", "D-TARGET")
	read(filtered+"&assignment=no-longer-assigned", "observed", &two, "B-RETIRED")
	read(awaiting+"&cursor="+aderead.RecordID("Z-END"), "observed", &two)
	if p := f.page(filtered + "&serial=E-TARGET&enrolment=enrolled"); len(p.Devices) != 1 || p.Devices[0].Enrollment.Pending == nil {
		t.Fatalf("active with pending not retained=%+v", p)
	}
	for _, query := range []string{"view=", "view=other", "serial=TARGET", "view=filtered&search=", "view=filtered&profile=profile%3A", "view=filtered&profile=bare", "view=filtered&assignment=", "view=filtered&enrolment=unknown", "view=filtered&model=", "view=filtered&serial=%00", "view=filtered&model=%ff", "view=filtered&serial=a&serial=b"} {
		if w := f.get(base + "?" + query); w.Code != http.StatusBadRequest {
			t.Fatalf("query %q = %d want 400", query, w.Code)
		}
	}
	for _, query := range []string{"Target+model", aderead.RecordID("F-MODEL")} {
		p := f.page(base + "?search=" + query)
		if len(p.Devices) != 1 || p.Devices[0].Serial != "F-MODEL" {
			t.Fatalf("legacy broad search=%+v", p)
		}
	}
	if w := f.get(base); bytes.Contains(w.Body.Bytes(), []byte(`"fleetNoProfileCount"`)) {
		t.Fatal("legacy response gained an unexpected field")
	}
	f.exec(`UPDATE users SET state='disabled' WHERE id=$1`, f.session.UserID)
	if w := f.get(filtered); w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
		t.Fatalf("revoked user got %d", w.Code)
	}
}

func TestADEReadHTTPNoTokenUnknownDeletionAndFailures(t *testing.T) {
	t.Parallel()
	f := newADEReadFixture(t)
	// Historical observations belonging to another server do not become this
	// instance's no-token or later registered-token result.
	f.exec(`INSERT INTO mdm_ade_sync_state(server_id,credential_version) VALUES('other-server','other-version')`)
	f.exec(`INSERT INTO mdm_ade_devices(server_id,serial_number,document,effective_second,effective_nanosecond,deleted) VALUES('other-server','FOREIGN','{"serial_number":"FOREIGN"}',0,0,false)`)
	p := f.page("/api/v1/mdm/ade-devices")
	if p.Status != "no-token" || len(p.Devices) != 0 || p.Sync.Status != "unknown" {
		t.Fatalf("no-token=%+v", p)
	}
	for _, path := range []string{"/api/v1/mdm/ade-devices?cursor=", "/api/v1/mdm/ade-devices?cursor=Uw&cursor=Uw", "/api/v1/mdm/ade-devices?other=1", "/api/v1/mdm/ade-devices/bad=", "/api/v1/mdm/enrolments/not-a-uuid/ade"} {
		if w := f.get(path); w.Code != 400 {
			t.Fatalf("invalid %s=%d", path, w.Code)
		}
	}
	for _, header := range []string{"X-CSRF-Token", "Sec-Fetch-Site", "Sec-Fetch-Mode"} {
		r := mdmDeviceRouteRequest("GET", "/api/v1/mdm/ade-devices")
		r.Header.Del(header)
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, r)
		if w.Code != 400 && w.Code != 401 {
			t.Fatalf("missing %s=%d", header, w.Code)
		}
	}
	for _, header := range []string{"Content-Type", "Content-Encoding", "Idempotency-Key"} {
		r := mdmDeviceRouteRequest("GET", "/api/v1/mdm/ade-devices")
		r.Header.Set(header, "forbidden")
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, r)
		if w.Code != 400 {
			t.Fatalf("unexpected %s=%d", header, w.Code)
		}
	}
	f.register("UNKNOWN", "DELETED")
	p = f.page("/api/v1/mdm/ade-devices")
	if p.Status != "observed" || p.Sync.Status != "current" || len(p.Devices) != 2 {
		t.Fatalf("observed=%+v", p)
	}
	for _, test := range []struct {
		query string
		want  []string
	}{
		{"unKNOWN", []string{"UNKNOWN"}},
		{"FOREIGN", []string{}}, // a different registered server
		{"Mac+mini", []string{"DELETED", "UNKNOWN"}},
		{"%25", []string{}},
	} {
		result := f.page("/api/v1/mdm/ade-devices?search=" + test.query)
		got := []string{}
		for _, device := range result.Devices {
			got = append(got, device.Serial)
		}
		if !slices.Equal(got, test.want) || result.NextCursor != nil {
			t.Fatalf("ADE search %s: got %v, want %v; cursor %v", test.query, got, test.want, result.NextCursor)
		}
	}
	if d := f.device("UNKNOWN"); d.Enrollment.State != "unknown" || d.AssignmentState != "assigned" || d.Enrollment.Active != nil || d.Enrollment.Pending != nil || d.Model == nil || *d.Model != "Mac mini" || d.ProfileStatus == nil || *d.ProfileStatus != "assigned" || d.ProfileUUID == nil || *d.ProfileUUID != "profile" || d.ProfileName == nil || *d.ProfileName != "Fixture" || d.AssignedDate == nil || !d.AssignedDate.Equal(time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)) {
		t.Fatalf("no bridge laundered=%+v", d)
	}
	// A manual channel sharing the serial must not create the first ADE edge.
	f.exec(`INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES('manual-private-channel','UNKNOWN','Macmini9,1','macOS','27.0')`)
	if d := f.device("UNKNOWN"); d.Enrollment.State != "unknown" {
		t.Fatal("serial-only attribution")
	}
	tx, err := f.sync.BeginSync(f.ctx, adesync.Binding{ServerID: "read-server", CredentialVersion: f.version})
	if err != nil {
		t.Fatal(err)
	}
	op, at := ade.OperationType("deleted"), time.Now().UTC()
	if err = tx.Apply(f.ctx, []ade.Device{{SerialNumber: "DELETED", OpType: &op, OpDate: &at}}, at); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx, adesync.Cursor{Value: "after-delete", ObservedAt: at}); err != nil {
		t.Fatal(err)
	}
	tx.Close(f.ctx)
	f.observe(true) // positive deletion survives reset; other absence stays unknown.
	deleted := f.device("DELETED")
	if deleted.AssignmentState != "no-longer-assigned" || deleted.LastSyncOp == nil || deleted.LastSyncOp.Type != "deleted" {
		t.Fatalf("lost deletion=%+v", deleted)
	}
	// Retained receipt observations keep a vanished serial visible without
	// manufacturing a tombstone or a not-enrolled verdict.
	if d := f.device("UNKNOWN"); d.AssignmentState != "unknown" || d.Enrollment.State != "unknown" {
		t.Fatalf("reset absence manufactured certainty=%+v", d)
	}
	f.exec(`UPDATE users SET state='disabled' WHERE id=$1`, f.session.UserID)
	if w := f.get("/api/v1/mdm/ade-devices"); w.Code != 401 && w.Code != 403 {
		t.Fatalf("revoked user=%d", w.Code)
	}
	f.exec(`UPDATE users SET state='active' WHERE id=$1`, f.session.UserID)
	// A real missing dependency must be an unavailable response, not no-token or
	// a successful empty list. Rename only this isolated test database's table.
	if _, err = f.h.MigrationPool().Exec(f.ctx, `ALTER TABLE mdm_ade_sync_state RENAME TO fixture_unavailable_sync_state`); err != nil {
		t.Fatal(err)
	}
	if w := f.get("/api/v1/mdm/ade-devices"); w.Code != 503 {
		t.Fatalf("storage failure=%d %s", w.Code, w.Body)
	}
}

// These are persisted lineage preconditions, not MachineInfo/issuer/check-in
// production acceptance. Canonical deferred constraints validate every receipt.
func (f *adeReadFixture) lineage(serial, channel, state string) (uuid.UUID, [32]byte) {
	f.t.Helper()
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	exec := func(sql string, args ...any) {
		f.t.Helper()
		if _, e := tx.Exec(f.ctx, sql, args...); e != nil {
			f.t.Fatal(e)
		}
	}
	var reserved time.Time
	if err = tx.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&reserved); err != nil {
		f.t.Fatal(err)
	}
	deadline := reserved.Add(15 * time.Minute)
	challenge := sha256.Sum256([]byte(uuid.NewString()))
	zero := sha256.Sum256(nil)
	exec(`INSERT INTO mdm_scep_challenges(digest,expires_at) VALUES($1,$2)`, challenge[:], deadline)
	exec(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask,issued_at) VALUES($1,8191,$2)`, challenge[:], reserved)
	exec(`INSERT INTO mdm_ade_profile_provenance(challenge_sha256,server_id,credential_reference,credential_version,intended_profile_uuid,serial_number,claimed_udid,signer_policy_id,machineinfo_sha256,machineinfo_signer_sha256,machineinfo_anchor_sha256,machineinfo_metadata,rights_mask,reserved_at,pending_deadline) VALUES($1,'read-server','postgres:mdm-ade-token',$2,'profile',$3,$4,'brewmdm.ade.machineinfo.signed-claim-lineage.v1',$5,$5,$5,'{}',8191,$6,$7)`, challenge[:], f.version, serial, channel, zero[:], reserved, deadline)
	exec(`INSERT INTO mdm_ade_bridge_events(challenge_sha256,revision,kind,state,occurred_at) VALUES($1,1,'reserved','reserved',$2)`, challenge[:], reserved)
	exec(`INSERT INTO mdm_ade_enrolment_bridges(challenge_sha256,server_id,serial_number,claimed_udid,revision,state,updated_at) VALUES($1,'read-server',$2,$3,1,'reserved',$4)`, challenge[:], serial, channel, reserved)
	admission := func(revision int) {
		exec(`INSERT INTO mdm_ade_bridge_admissions(challenge_sha256,revision,envelope_revision,credential_expires_at,receipt_id,baseline_receipt_id,readback_receipt_id,assignment_intent_id,assignment_receipt_id,sync_started_at,sync_completed_at,checked_at)
 SELECT $1,$2,1,c.expires_at,r.receipt_id,r.baseline_receipt_id,rb.receipt_id,a.intent_id,ar.assignment_receipt_id,r.sync_started_at,r.sync_completed_at,$3
 FROM mdm_instance_credentials c JOIN mdm_ade_sync_state s ON s.server_id=c.server_uuid JOIN mdm_ade_sync_receipts r ON r.receipt_id=s.bridge_receipt_id
 JOIN mdm_ade_bridge_readbacks rb ON rb.server_id=s.server_id AND rb.serial_number=$4
 JOIN mdm_ade_profile_assignments a ON a.server_id=s.server_id AND a.serial_number=$4
 JOIN mdm_ade_bridge_assignment_receipts ar ON ar.intent_id=a.intent_id AND ar.serial_number=$4
 WHERE c.credential_kind='ade-token'`, challenge[:], revision, reserved, serial)
	}
	admission(1)
	var id uuid.UUID
	var certificate [32]byte
	if state != "reserved" {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			f.t.Fatal(e)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: reserved.Add(-time.Minute), NotAfter: reserved.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		der, e := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if e != nil {
			f.t.Fatal(e)
		}
		cert, e := x509.ParseCertificate(der)
		if e != nil {
			f.t.Fatal(e)
		}
		certificate = sha256.Sum256(der)
		exec(`UPDATE mdm_scep_challenges SET consumed_at=$2 WHERE digest=$1`, challenge[:], reserved)
		exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES($1,$2,$3)`, certificate[:], der, cert.NotAfter)
		exec(`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, certificate[:], challenge[:])
		exec(`INSERT INTO mdm_ade_bridge_events(challenge_sha256,revision,previous_revision,kind,state,initial_certificate_sha256,current_certificate_sha256,occurred_at) VALUES($1,2,1,'issued','reserved',$2,$2,$3)`, challenge[:], certificate[:], reserved)
		exec(`UPDATE mdm_ade_enrolment_bridges SET revision=2,initial_certificate_sha256=$2,current_certificate_sha256=$2 WHERE challenge_sha256=$1`, challenge[:], certificate[:])
		admission(2)
		exec(`INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES($1,$2,'Macmini9,1','macOS','27.0')`, channel, serial)
		var generation uuid.UUID
		if e = tx.QueryRow(f.ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1 RETURNING authentication_generation`, channel).Scan(&generation); e != nil {
			f.t.Fatal(e)
		}
		exec(`UPDATE mdm_scep_identities SET device_channel_id=$2 WHERE certificate_sha256=$1`, certificate[:], channel)
		exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, certificate[:])
		exec(`INSERT INTO mdm_ade_bridge_authentications(challenge_sha256,certificate_sha256,device_channel_id,authentication_generation,authenticated_at) VALUES($1,$2,$3,$4,$5)`, challenge[:], certificate[:], channel, generation, reserved)
		exec(`INSERT INTO mdm_ade_bridge_events(challenge_sha256,revision,previous_revision,kind,state,initial_certificate_sha256,current_certificate_sha256,device_channel_id,occurred_at) VALUES($1,3,2,'authenticated','authenticated',$2,$2,$3,$4)`, challenge[:], certificate[:], channel, reserved)
		exec(`UPDATE mdm_ade_enrolment_bridges SET revision=3,state='authenticated',device_channel_id=$2 WHERE challenge_sha256=$1`, challenge[:], channel)
		admission(3)
		if state == "active" {
			id = uuid.New()
			exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'private-topic','private-magic','01',1)`, id, channel)
			exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id)
			exec(`INSERT INTO mdm_ade_bridge_events(challenge_sha256,revision,previous_revision,kind,state,initial_certificate_sha256,current_certificate_sha256,device_channel_id,actual_enrolment_id,occurred_at) VALUES($1,4,3,'activated','active',$2,$2,$3,$4,$5)`, challenge[:], certificate[:], channel, id, reserved)
			exec(`UPDATE mdm_ade_enrolment_bridges SET revision=4,state='active',actual_enrolment_id=$2 WHERE challenge_sha256=$1`, challenge[:], id)
			admission(4)
		}
	}
	if err = tx.Commit(f.ctx); err != nil {
		f.t.Fatal(err)
	}
	return id, certificate
}

func TestADEReadHTTPCurrentLineagePendingAndIndependentAxes(t *testing.T) {
	t.Parallel()
	f := newADEReadFixture(t)
	f.register("ACTIVE", "PENDING", "UNKNOWN")
	enrolment, certificate := f.lineage("ACTIVE", "private-active-channel", "active")
	f.lineage("ACTIVE", "private-active-channel", "reserved") // same-origin pending coexistence
	f.lineage("PENDING", "private-pending-channel", "reserved")
	d := f.device("ACTIVE")
	if d.Enrollment.State != "active" || d.Enrollment.Active == nil || d.Enrollment.Active.EnrolmentID != enrolment.String() || d.Enrollment.Pending == nil {
		t.Fatalf("active+pending=%+v", d)
	}
	if d.Enrollment.Active.Agent.Status != "uncorrelated" || d.Enrollment.Active.Agent.DeviceID != nil {
		t.Fatal("fabricated agent")
	}
	endpoint, observation := uuid.New(), uuid.New()
	f.exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'ADE read endpoint','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, f.session.UserID)
	f.exec(`INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) VALUES($1,$2,clock_timestamp(),clock_timestamp(),$3,'{"hardware":{"serialNumber":"ACTIVE","modelIdentifier":"Macmini9,1"},"operatingSystem":{"name":"macOS","version":"27.0"}}')`, observation, endpoint, bytes.Repeat([]byte{0x44}, 32))
	f.exec(`INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,clock_timestamp(),clock_timestamp())`, endpoint, observation)
	d = f.device("ACTIVE")
	if d.Enrollment.Active.Agent.Status != "high" || d.Enrollment.Active.Agent.DeviceID == nil || *d.Enrollment.Active.Agent.DeviceID != endpoint.String() {
		t.Fatalf("complete tuple not correlated=%+v", d)
	}
	if p := f.page("/api/v1/devices/" + endpoint.String() + "/ade"); len(p.Devices) != 1 || p.Devices[0].Serial != "ACTIVE" {
		t.Fatalf("endpoint reverse=%+v", p)
	}
	// Exercise a real local TLS listener/client with the real session store,
	// handler and PostgreSQL, rather than only recorder/component rendering.
	server := httptest.NewTLSServer(f.router)
	defer server.Close()
	request, err := http.NewRequestWithContext(f.ctx, http.MethodGet, server.URL+"/api/v1/mdm/ade-devices", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header = mdmDeviceRouteRequest(http.MethodGet, "/api/v1/mdm/ade-devices").Header.Clone()
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || response.StatusCode != 200 {
		t.Fatalf("actual HTTP=%d %s err=%v", response.StatusCode, wire, err)
	}
	var actual aderead.Page
	if json.Unmarshal(wire, &actual) != nil || len(actual.Devices) != 3 {
		t.Fatal("actual HTTP did not return three ADE records")
	}
	if dir := os.Getenv("ADE_READ_CAPTURE_DIR"); dir != "" {
		if !filepath.IsAbs(dir) {
			t.Fatal("capture path must be absolute")
		}
		// #nosec G703 -- opt-in absolute capture directory from the test environment; fixed capture name.
		if err = os.WriteFile(filepath.Join(dir, "actual-http-page.json"), wire, 0600); err != nil {
			t.Fatal(err)
		}
	}
	f.exec(`INSERT INTO mdm_ade_device_refusals(server_id,serial_number,stage,cause,refused_at) VALUES ('read-server','ACTIVE','authenticate','bridge-candidates-changed',clock_timestamp())`)
	linked := f.page("/api/v1/devices/" + endpoint.String() + "/ade")
	if len(linked.Devices) != 1 || linked.Devices[0].LastRefusal == nil || linked.Devices[0].LastRefusal.Cause != "bridge-candidates-changed" {
		t.Fatal("missing refusal on correlated device")
	}
	// Provenance serial must not fill a missing MDM-observed serial to pass the
	// independent correlation contract, even with a retained explicit binding.
	f.exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,'private-active-channel',$2,'verified','verified','{}',$3,clock_timestamp())`, uuid.New(), endpoint, bytes.Repeat([]byte{0x45}, 32))
	f.exec(`UPDATE mdm_devices SET serial_number=NULL WHERE device_channel_id='private-active-channel'`)
	d = f.device("ACTIVE")
	if d.Enrollment.Active == nil || d.Enrollment.Active.Agent.Status != "uncorrelated" || d.Enrollment.Active.Agent.DeviceID != nil {
		t.Fatalf("borrowed serial or explicit-bind bypass=%+v", d)
	}
	if p := f.page("/api/v1/devices/" + endpoint.String() + "/ade"); len(p.Devices) != 0 {
		t.Fatal("endpoint reverse used incomplete tuple")
	}
	f.exec(`UPDATE mdm_devices SET serial_number='ACTIVE' WHERE device_channel_id='private-active-channel'`)
	if d = f.device("PENDING"); d.Enrollment.State != "pending" || d.Enrollment.Active != nil || d.Enrollment.Pending == nil {
		t.Fatalf("pending=%+v", d)
	}
	// The replaced profile's removal, observed after the assignment, is not a
	// contradiction of the current assignment.
	f.observeReplacedProfileRemoval("PENDING")
	if d = f.device("PENDING"); d.Enrollment.State != "pending" || d.Enrollment.Pending == nil {
		t.Fatalf("replaced profile removal contradicted the assignment=%+v", d)
	}
	reverse := f.page("/api/v1/mdm/enrolments/" + enrolment.String() + "/ade")
	if len(reverse.Devices) != 1 || reverse.Devices[0].Serial != "ACTIVE" {
		t.Fatalf("reverse enrollment=%+v", reverse)
	}
	// A registered failure attempt makes observation recency stale without
	// invalidating independently current active MDM lineage.
	attempt, err := f.sync.BeginSync(f.ctx, adesync.Binding{ServerID: "read-server", CredentialVersion: f.version})
	if err != nil {
		t.Fatal(err)
	}
	attempt.Close(f.ctx)
	page := f.page("/api/v1/mdm/ade-devices?view=filtered")
	activity := f.page("/api/v1/mdm/enrolments/" + enrolment.String() + "/ade")
	if page.Sync.Status != "stale" || activity.Sync.Status != page.Sync.Status ||
		page.Sync.CompletedAt == nil || activity.Sync.CompletedAt == nil || !page.Sync.CompletedAt.Equal(*activity.Sync.CompletedAt) {
		t.Fatalf("Automated and Activity disagreed on the retained failed-attempt observation: %+v / %+v", page.Sync, activity.Sync)
	}
	d = f.device("ACTIVE")
	if d.Enrollment.State != "active" || d.Enrollment.Active == nil || d.Enrollment.Pending != nil {
		t.Fatalf("assignment failure retired active or kept eligible pending=%+v", d)
	}
	f.observe(true, "ACTIVE", "PENDING", "UNKNOWN")
	// Current generation is mandatory, not just historical B/H existence.
	f.exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='private-active-channel'`)
	d = f.device("ACTIVE")
	if d.Enrollment.Active != nil {
		t.Fatalf("generation drift still active=%+v", d)
	}
	// No lifecycle row changes were made by any GET; the persisted active state
	// and signer remain, even when the read cannot qualify them as current.
	var state string
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT state FROM mdm_ade_enrolment_bridges WHERE current_certificate_sha256=$1`, certificate[:]).Scan(&state); err != nil || state != "active" {
		t.Fatalf("reader mutated state=%s err=%v", state, err)
	}
	for _, needle := range []string{"private-active-channel", "private-topic", "certificate_sha256", "challenge", "machineinfo"} {
		body, _ := json.Marshal(d)
		if bytes.Contains(body, []byte(needle)) {
			t.Fatalf("private data in DTO: %s", needle)
		}
	}
}

func TestADELastRefusalScopedToAuthorisedRecord(t *testing.T) {
	t.Parallel()
	f := newADEReadFixture(t)
	f.register("ACTIVE", "OTHER")
	id, _ := f.lineage("ACTIVE", "private-active-channel", "active")
	f.exec(`INSERT INTO mdm_ade_device_refusals VALUES ('read-server','ACTIVE','authenticate','bridge-candidates-changed',clock_timestamp()),('foreign-server','OTHER','scep','bridge-expired',clock_timestamp())`)
	const base = "/api/v1/mdm/ade-devices"
	detail := base + "/" + aderead.RecordID("ACTIVE")
	for _, url := range []string{base, base + "?view=filtered", detail, "/api/v1/mdm/enrolments/" + id.String() + "/ade"} {
		w := f.get(url)
		b := w.Body.Bytes()
		if w.Code != 200 || bytes.Count(b, []byte(`"lastRefusal"`)) != 1 || !bytes.Contains(b, []byte(`"cause":"bridge-candidates-changed"`)) || !bytes.Contains(b, []byte(`"refusedAt"`)) || bytes.Contains(b, []byte("private-active-channel")) || bytes.Contains(b, []byte("read-server")) || bytes.Contains(b, []byte("bridge-expired")) {
			t.Fatalf("missing or unmasked refusal at %s: %d", url, w.Code)
		}
	}
	if w := f.get(base + "/" + aderead.RecordID("OTHER")); w.Code != 200 || bytes.Contains(w.Body.Bytes(), []byte("lastRefusal")) {
		t.Fatal("unrelated record gained a refusal")
	}
	f.exec(`UPDATE users SET state='disabled' WHERE id=$1`, f.session.UserID)
	if w := f.get(detail); (w.Code != 401 && w.Code != 403) || bytes.Contains(w.Body.Bytes(), []byte("bridge-candidates-changed")) {
		t.Fatal("revoked reader saw refusal")
	}
}
