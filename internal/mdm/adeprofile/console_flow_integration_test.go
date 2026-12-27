package adeprofile_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adeprofile"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

const (
	fixtureServer  = "fixture-ade-server"
	fixtureVersion = "11111111-1111-4111-8111-111111111111"
	consoleOrigin  = "https://console.example.test"
	deviceOrigin   = "https://devices.example.test"
)

type token struct{}

func (token) Load(_ context.Context, c ade.CredentialCoordinates) (*ade.ServerToken, error) {
	return ade.ParseServerToken([]byte(`{"consumer_key":"constructed","consumer_secret":"constructed-secret","access_token":"constructed-access","access_secret":"constructed-access-secret","access_token_expiry":"2031-01-01T00:00:00Z"}`), c, time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
}

// apple is a stateful stand-in for the provider: its devices, the profile each
// one carries, and how it answers an assignment.
type apple struct {
	t               *testing.T
	devices         map[string]string
	answers         map[string]string
	families        map[string]string
	throttleOnce    string
	rejectCursor    bool
	defined         []map[string]any
	assignments     int
	calls           int
	failAssign      int
	failProfile     int
	nextProfile     string
	failSync        int
	omitIncremental bool
	operations      int
	emptyOperations map[string]providerOperation

	omitFullOperation  bool
	omitAssignedSerial string
}

type providerOperation struct {
	kind string
	at   time.Time
}

func (a *apple) RoundTrip(r *http.Request) (*http.Response, error) {
	a.calls++
	body, status := map[string]any{}, http.StatusOK
	switch r.URL.Path {
	case "/session":
		body["auth_session_token"] = "constructed-session"
	case "/server/devices", "/devices/sync":
		if a.failSync != 0 {
			status, body = a.failSync, map[string]any{"error": "constructed-private-upstream"}
			break
		}
		a.operations++
		at := time.Now().UTC().Add(time.Duration(a.operations) * time.Millisecond).Format(time.RFC3339Nano)
		if r.URL.Path == "/devices/sync" && a.rejectCursor {
			var request struct {
				Cursor string `json:"cursor"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				a.t.Fatal(err)
			}
			if request.Cursor == "discarded-page" {
				a.rejectCursor = false
				status, body = http.StatusBadRequest, map[string]any{"error": "INVALID_CURSOR"}
			} else {
				device := map[string]any{"serial_number": "ROLLED-BACK", "device_family": "Mac", "op_type": "added", "op_date": at, "profile_status": "empty"}
				body = map[string]any{"cursor": "discarded-page", "fetched_until": at, "more_to_follow": true, "devices": []map[string]any{device}}
			}
			break
		}
		devices := []map[string]any{}
		for serial, profile := range a.devices {
			if r.URL.Path == "/devices/sync" && a.omitIncremental {
				break
			}
			if profile != "" && serial == a.omitAssignedSerial {
				continue
			}
			family := a.families[serial]
			if family == "" {
				family = "Mac"
			}
			device := map[string]any{"serial_number": serial, "device_family": family, "op_type": "modified", "op_date": at, "profile_status": "empty"}
			if family == "Mac" {
				device["model"] = "Mac mini"
			}
			if profile != "" {
				device["profile_uuid"], device["profile_status"] = profile, "assigned"
			} else if op, ok := a.emptyOperations[serial]; ok {
				date := op.at.UTC().Format(time.RFC3339Nano)
				device["op_type"], device["op_date"] = op.kind, date
				if op.kind == "added" {
					device["device_assigned_date"] = date
				}
			}
			if r.URL.Path == "/server/devices" && a.omitFullOperation {
				delete(device, "op_type")
				delete(device, "op_date")
			}
			devices = append(devices, device)
		}
		body = map[string]any{"cursor": "cursor", "fetched_until": at, "more_to_follow": false, "devices": devices}
	case "/profile":
		var definition map[string]any
		if json.NewDecoder(r.Body).Decode(&definition) != nil {
			a.t.Error("the provider received no definition")
		}
		if a.failProfile != 0 {
			status, body = a.failProfile, map[string]any{"error": "constructed-private-upstream"}
			break
		}
		a.defined = append(a.defined, definition)
		body["profile_uuid"] = "PROFILE-ONE"
		if a.nextProfile != "" {
			body["profile_uuid"] = a.nextProfile
		}
	case "/profile/devices":
		a.assignments++
		if a.failAssign != 0 {
			status, body = a.failAssign, map[string]any{"error": "constructed-private-upstream"}
			break
		}
		var request struct {
			Profile string   `json:"profile_uuid"`
			Devices []string `json:"devices"`
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil {
			a.t.Error("the provider received no assignment")
		}
		results := map[string]string{}
		for _, serial := range request.Devices {
			results[serial] = "SUCCESS"
			if answer := a.answers[serial]; answer != "" {
				results[serial] = answer
			}
			if a.throttleOnce == serial {
				results[serial], a.throttleOnce = "THROTTLED", ""
			}
			if results[serial] == "SUCCESS" {
				a.devices[serial] = request.Profile
			}
		}
		body = map[string]any{"profile_uuid": request.Profile, "devices": results}
	default:
		a.t.Errorf("unexpected provider request %s", r.URL.Path)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		a.t.Error(err)
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(raw))}, nil
}

type console struct {
	t          *testing.T
	h          *testdb.Harness
	router     http.Handler
	runner     *adeprofile.Runner
	apple      *apple
	connect    adeprofile.Connector
	owner      uuid.UUID
	logs       *bytes.Buffer
	contactErr error
}

// seed writes synthetic prerequisites without disabling schema guards.
func (c *console) seed(sql string, args ...any) {
	c.t.Helper()
	if _, err := c.h.AdminPool().Exec(c.t.Context(), sql, args...); err != nil {
		c.t.Fatal(err)
	}
}

func marker(value byte, size int) []byte { return bytes.Repeat([]byte{value}, size) }

// user mints a real general OIDC session with the two distinct fixture markers.
// Both users belong to the same configured issuer.
func (c *console) user(value byte, role string) uuid.UUID {
	c.t.Helper()
	ctx := c.t.Context()
	user := uuid.New()
	c.seed(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role)
	var identity uuid.UUID
	if value == ownerSession {
		identity = testdb.SeedActiveOIDCIdentity(ctx, c.t, c.h, user)
		// The current session authority admits only a startup-bound connection.
		// Bind this fixture's connection only, without contacting an issuer.
		c.seed(`UPDATE oidc_connections SET trust_digest = sha256('ADE profile fixture trust')
WHERE id = (SELECT connection_id FROM oidc_identities WHERE id = $1)`, identity)
	} else if err := c.h.ApplicationPool().QueryRow(ctx, `
INSERT INTO oidc_identities(connection_id,issuer,subject,user_id)
SELECT id,issuer,$1,$2 FROM oidc_connections WHERE state='active'
RETURNING id`, "subject-"+user.String(), user).Scan(&identity); err != nil {
		c.t.Fatal(err)
	}
	tx, err := c.h.ApplicationPool().Begin(ctx)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	random := io.MultiReader(
		bytes.NewReader(marker(value, int(browserauth.BrowserAuthGeneralSessionTokenBytes))),
		bytes.NewReader(marker(value+1, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))),
	)
	if _, err := auth.MintOIDCGeneralSessionV1(ctx, tx, user, identity, random); err != nil {
		c.t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		c.t.Fatal(err)
	}
	return user
}

const ownerSession, adminSession, operatorSession = byte(0x41), byte(0x51), byte(0x61)

func newConsole(t *testing.T, devices ...string) *console {
	t.Helper()
	return newConsoleWithRoutes(t, nil, devices...)
}

func newConsoleWithRoutes(t *testing.T, configure func(*console, *httpapi.RouterConfig), devices ...string) *console {
	t.Helper()
	return syncConsole(t, newUnsyncedConsoleWithRoutes(t, configure, devices...))
}

func syncConsole(t *testing.T, c *console) *console {
	t.Helper()
	lifecycle, clearCredential, err := c.connect(t.Context(), fixtureServer, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clearCredential()
	if _, err = lifecycle.SyncWithSummary(t.Context()); err != nil {
		t.Fatal(err)
	}
	return c
}

func newUnsyncedConsoleWithRoutes(t *testing.T, configure func(*console, *httpapi.RouterConfig), devices ...string) *console {
	t.Helper()
	return newUnsyncedConsoleAtOrigin(t, configure, deviceOrigin, devices...)
}

func newUnsyncedConsoleAtOrigin(t *testing.T, configure func(*console, *httpapi.RouterConfig), origin string, devices ...string) *console {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	c := &console{t: t, h: testdb.StartWithSchema(t, source), logs: &bytes.Buffer{}}
	c.apple = &apple{t: t, devices: map[string]string{}, answers: map[string]string{}}
	for _, serial := range devices {
		c.apple.devices[serial] = ""
	}
	c.owner = c.user(ownerSession, "owner")
	c.user(adminSession, "admin")
	c.user(operatorSession, "operator")
	// The connector below uses a fixture transport and never opens the custody
	// blob. Give the coordinate an inert row so the real custody guard applies.
	c.seed(`INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag)
VALUES($1,1,1,decode(repeat('00',12),'hex'),decode('01','hex'),decode(repeat('00',16),'hex'))`, fixtureVersion)
	c.seed(`INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,expires_at,account_hint,server_uuid,server_name)
VALUES('ade-token','postgres:mdm-ade-token',$1,clock_timestamp()+interval '200 days','synthetic hint',$2,'Synthetic ADE server')`, fixtureVersion, fixtureServer)
	pool := c.h.ApplicationPool()
	store, err := adesync.NewPostgresStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	c.connect = func(ctx context.Context, server string, beforeExchange func(context.Context) error) (adeprofile.Lifecycle, func(), error) {
		if server != fixtureServer {
			return nil, nil, adeprofile.ErrAccountChanged
		}
		client, err := ade.NewClient(ade.ClientConfig{UserAgent: "BrewMDM console fixture", Now: func() time.Time { return time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC) }, Transport: c.apple, BeforeExchange: beforeExchange}, token{})
		if err != nil {
			return nil, nil, err
		}
		if err = client.BindCredential(ctx, ade.CredentialCoordinates{Reference: "constructed", Version: fixtureVersion}); err != nil {
			return nil, nil, err
		}
		service, err := adesync.New(client, store, adesync.Binding{ServerID: fixtureServer, CredentialVersion: fixtureVersion}, origin)
		return service, client.ClearCredential, err
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	bounds, err := adeprofile.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	settings := runtimesettings.NewStore(pool, runtimesettings.Shipped)
	contact := func(ctx context.Context, tx pgx.Tx) (adesync.ContactDefaults, error) {
		if c.contactErr != nil {
			return adesync.ContactDefaults{}, c.contactErr
		}
		organisation, err := settings.OrganisationInTx(ctx, tx)
		if err != nil {
			return adesync.ContactDefaults{}, err
		}
		return adesync.ContactDefaults{SupportEmailAddress: organisation.SupportEmail, SupportPhoneNumber: organisation.SupportPhone}, nil
	}
	service, err := adeprofile.NewService(pool, audit.NewPostgresAppender(), limits, origin, contact)
	if err != nil {
		t.Fatal(err)
	}
	if c.runner, err = adeprofile.NewRunner(pool, audit.NewPostgresAppender(), c.connect, service.Wake(), slog.New(slog.NewTextHandler(c.logs, nil))); err != nil {
		t.Fatal(err)
	}
	deviceReads, err := aderead.NewService(pool, limits, limits.PageItems, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	config := httpapi.RouterConfig{
		ReleaseVersion:       "ade-fixture",
		Ready:                consoleReadiness{},
		OIDCSessionAuthority: true,
		ADERead:              &httpapi.ADEReadRoutesConfig{Sessions: auth.NewStore(pool), Service: deviceReads, ExpectedOrigin: consoleOrigin, Limits: limits},
		ADEProfiles:          &httpapi.ADEProfileRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: consoleOrigin, Limits: limits, RequestBytes: bounds.RequestBytes},
	}
	if configure != nil {
		configure(c, &config)
	}
	c.router, err = httpapi.NewRouter(config)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type consoleReadiness struct{}

func (consoleReadiness) Ready(context.Context) error { return nil }

func (c *console) request(session byte, method, path, body string) *httptest.ResponseRecorder {
	c.t.Helper()
	w := httptest.NewRecorder()
	c.router.ServeHTTP(w, consoleRequest(session, method, path, body))
	return w
}

func consoleRequest(session byte, method, path, body string) *http.Request {
	r := httptest.NewRequest(method, consoleOrigin+path, nil)
	if method == http.MethodPost {
		r = httptest.NewRequest(method, consoleOrigin+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	}
	if method == http.MethodPost || method == http.MethodDelete {
		r.Header.Set("Origin", consoleOrigin)
	}
	csrf := base64.RawURLEncoding.EncodeToString(marker(session+1, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	// These are request cookies only: AddCookie sends name and value, not
	// attributes. The response CSRF cookie remains readable by the browser.
	r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(marker(session, int(browserauth.BrowserAuthGeneralSessionTokenBytes))), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	r.Header.Set("X-CSRF-Token", csrf)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	return r
}

func decode[T any](c *console, w *httptest.ResponseRecorder, status int) T {
	c.t.Helper()
	var out T
	if w.Code != status || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		c.t.Fatalf("response = %d %s, want %d", w.Code, w.Body, status)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		c.t.Fatal("missing no-store")
	}
	return out
}

func definition(id uuid.UUID, change map[string]any) string {
	value := map[string]any{
		"changeId": id.String(), "platform": "macos", "osMajor": 27, "osMinor": 0, "profileName": "Office Macs",
		"isSupervised": true, "isMandatory": true, "isMdmRemovable": false, "awaitDeviceConfigured": true,
		"skipSetupItems": []string{"Siri", "FileVault"}, "department": nil,
	}
	for key, item := range change {
		value[key] = item
	}
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func assignment(id uuid.UUID, serials ...string) string {
	ids := []string{}
	for _, serial := range serials {
		ids = append(ids, aderead.RecordID(serial))
	}
	raw, err := json.Marshal(map[string]any{"changeId": id.String(), "deviceIds": ids})
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func (c *console) run(want bool) {
	c.t.Helper()
	ran, err := c.runner.RunOnce(c.t.Context())
	if err != nil || ran != want {
		c.t.Fatalf("RunOnce = %v %v, want %v", ran, err, want)
	}
}

func (c *console) change(id uuid.UUID) adeprofile.ChangeDetail {
	c.t.Helper()
	return decode[adeprofile.ChangeDetail](c, c.request(ownerSession, http.MethodGet, "/api/v1/mdm/ade-profile-changes/"+id.String(), ""), http.StatusOK)
}

func (c *console) list() adeprofile.Page {
	c.t.Helper()
	return decode[adeprofile.Page](c, c.request(ownerSession, http.MethodGet, "/api/v1/mdm/ade-profiles", ""), http.StatusOK)
}

func (c *console) define() {
	c.t.Helper()
	decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles", definition(uuid.New(), nil)), http.StatusAccepted)
	c.run(true)
}

func TestConsoleADEDefaultAssignsKnownEmptyDevice(t *testing.T) {
	t.Parallel()
	c := newConsole(t, "KNOWN-EMPTY", "KNOWN-PENDING", "KNOWN-IPAD")
	c.apple.devices["KNOWN-EXPLICIT"] = "EXPLICIT-PROFILE"
	c.apple.families = map[string]string{"KNOWN-IPAD": "iPad"}
	syncConsole(t, c)
	c.define()
	c.seed(`INSERT INTO mdm_ade_assignment_intents(intent_id,server_id,credential_version,profile_uuid,serials,attempt)
 VALUES($1,$2,$3,'PROFILE-ONE',ARRAY['KNOWN-PENDING'],1)`, uuid.New(), fixtureServer, fixtureVersion)
	const path = "/api/v1/mdm/ade-profile-defaults/macos"
	selection := `{"profileId":"` + aderead.RecordID("PROFILE-ONE") + `"}`
	preview := decode[struct {
		DefaultEligibleDevices map[string]int64 `json:"defaultEligibleDevices"`
	}](c, c.request(ownerSession, http.MethodGet, "/api/v1/mdm/ade-profiles", ""), http.StatusOK)
	decode[adeprofile.DefaultSelection](c, c.request(ownerSession, http.MethodPost, path, selection), http.StatusOK)
	// No sync happens between saving and the worker looking for work. The
	// worker's first incremental fetch also has no update for the known device.
	c.apple.omitIncremental = true
	if worked, err := c.runner.RunOnce(t.Context()); err != nil || !worked {
		t.Fatalf("saving a default did not queue the known empty device: worked=%t, err=%v", worked, err)
	}
	if got := c.apple.devices["KNOWN-EMPTY"]; got != "PROFILE-ONE" {
		t.Fatalf("known empty device has profile %q, want PROFILE-ONE", got)
	}
	if got := preview.DefaultEligibleDevices; !maps.Equal(got, map[string]int64{"macos": 1, "ios": 0, "ipados": 1}) {
		t.Fatalf("default preview = %v, want the eligible Mac and iPad only", got)
	}
	if got := c.apple.devices["KNOWN-EXPLICIT"]; got != "EXPLICIT-PROFILE" {
		t.Fatalf("explicit assignment was overwritten: %q", got)
	}
	// A device already assigned in the provider can later return empty. It
	// should not be exempt just because the server observed it before.
	c.apple.omitIncremental = false
	c.apple.devices["KNOWN-EXPLICIT"] = ""
	syncConsole(t, c)
	c.run(true)
	if got := c.apple.devices["KNOWN-EXPLICIT"]; got != "PROFILE-ONE" {
		t.Fatalf("device that returned empty has profile %q, want PROFILE-ONE", got)
	}
	syncConsole(t, c)
	c.run(false)
	if c.apple.assignments != 2 || c.apple.devices["KNOWN-PENDING"] != "" || c.apple.devices["KNOWN-IPAD"] != "" {
		t.Fatalf("default should send only the two eligible devices: devices=%v, calls=%d", c.apple.devices, c.apple.assignments)
	}
}

func TestConsoleADEDefaultAssignsNewDevicesOnce(t *testing.T) {
	t.Parallel()
	c := newConsole(t, "ALREADY-KNOWN")
	c.define()
	const path = "/api/v1/mdm/ade-profile-defaults/macos"
	set := func(body string) {
		t.Helper()
		decode[map[string]any](c, c.request(ownerSession, http.MethodPost, path, body), http.StatusOK)
	}
	first := `{"profileId":"` + aderead.RecordID("PROFILE-ONE") + `"}`
	decode[adeprofile.DefaultSelection](c, c.request(adminSession, http.MethodPost, path, first), http.StatusOK)
	if refused := c.request(operatorSession, http.MethodPost, path, first); refused.Code != http.StatusForbidden {
		t.Fatalf("unauthorised default = %d, want 403", refused.Code)
	}
	if wrong := c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profile-defaults/ios", first); wrong.Code != http.StatusNotFound {
		t.Fatalf("cross-platform default = %d, want 404", wrong.Code)
	}
	lifecycle, release, err := c.connect(t.Context(), fixtureServer, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	sync := func() {
		t.Helper()
		wantRetry := c.apple.rejectCursor
		summary, err := lifecycle.SyncWithSummary(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if summary.CursorResetRetry != wantRetry {
			t.Fatal("fixture cursor was not reset")
		}
	}
	c.apple.devices["NEW"] = ""
	c.apple.devices["EXPLICIT"] = "EXPLICIT-PROFILE"
	c.apple.throttleOnce, c.apple.rejectCursor = "NEW", true
	sync()
	sync()
	c.run(true)
	c.run(false)
	if c.apple.devices["NEW"] != "PROFILE-ONE" || c.apple.devices["EXPLICIT"] != "EXPLICIT-PROFILE" || c.apple.devices["ALREADY-KNOWN"] != "PROFILE-ONE" || c.apple.assignments != 2 {
		t.Fatalf("default and bounded throttle retry: devices = %v, calls = %d", c.apple.devices, c.apple.assignments)
	}
	type defaultPage struct {
		Profiles []struct {
			ProfileUUID string `json:"profileUuid"`
			IsDefault   bool   `json:"isDefault"`
		} `json:"profiles"`
		Changes []struct {
			adeprofile.Change
			Automatic bool `json:"automatic"`
		} `json:"changes"`
	}
	readList := func() defaultPage {
		return decode[defaultPage](c, c.request(ownerSession, http.MethodGet, "/api/v1/mdm/ade-profiles", ""), http.StatusOK)
	}
	page := readList()
	if len(page.Changes) != 2 || !page.Changes[0].Automatic || page.Changes[0].Outcome != adeprofile.OutcomeCompleted || page.Changes[0].DeviceCount != 2 {
		t.Fatalf("default assignment not recorded, or included a rolled-back page: %+v", page.Changes)
	}
	assigned := results(c.change(uuid.MustParse(page.Changes[0].ID)))
	if assigned["NEW"] != "assigned" || assigned["ALREADY-KNOWN"] != "assigned" {
		t.Fatalf("default assignment results = %v", assigned)
	}
	var auditCount int
	if err := c.h.MigrationPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events
 WHERE subject_id=$1 AND actor_user_id IS NULL AND data->>'kind'='default-assign'`, page.Changes[0].ID).Scan(&auditCount); err != nil || auditCount != 2 {
		t.Fatalf("system assignment audit = %d, %v", auditCount, err)
	}
	listed := decode[struct {
		Devices []struct {
			Serial            string `json:"serial"`
			AssignedByDefault bool   `json:"assignedByDefault"`
		} `json:"devices"`
	}](c, c.request(ownerSession, http.MethodGet, "/api/v1/mdm/ade-devices", ""), http.StatusOK)
	marked := []string{}
	for _, d := range listed.Devices {
		if d.AssignedByDefault {
			marked = append(marked, d.Serial)
		}
	}
	if !slices.Equal(marked, []string{"ALREADY-KNOWN", "NEW"}) {
		t.Fatalf("Automated marked %v; want only the accepted default", marked)
	}
	c.seed(`INSERT INTO mdm_ade_profiles(server_id,profile_uuid,platform,os_major,os_minor,definition,defined_credential_version)
SELECT server_id,'PROFILE-TWO',platform,os_major,os_minor,definition,defined_credential_version FROM mdm_ade_profiles WHERE server_id=$1 AND profile_uuid='PROFILE-ONE'`, fixtureServer)
	set(`{"profileId":"` + aderead.RecordID("PROFILE-TWO") + `"}`)
	for _, profile := range readList().Profiles {
		if profile.IsDefault != (profile.ProfileUUID == "PROFILE-TWO") {
			t.Fatalf("wrong default marker for %s: %v", profile.ProfileUUID, profile.IsDefault)
		}
	}
	c.apple.devices["AFTER-CHANGE"] = ""
	sync()
	c.run(true)
	set(`{"profileId":null}`)
	c.apple.devices["AFTER-CLEAR"] = ""
	sync()
	c.run(false)
	if c.apple.devices["NEW"] != "PROFILE-ONE" || c.apple.devices["AFTER-CHANGE"] != "PROFILE-TWO" || c.apple.devices["AFTER-CLEAR"] != "" || c.apple.assignments != 3 {
		t.Fatalf("changing/clearing a default changed existing assignments: devices = %v, calls = %d", c.apple.devices, c.apple.assignments)
	}
}

func (c *console) assignmentsPath() string {
	return "/api/v1/mdm/ade-profiles/" + aderead.RecordID("PROFILE-ONE") + "/assignments"
}

func results(detail adeprofile.ChangeDetail) map[string]string {
	out := map[string]string{}
	for _, device := range detail.Devices {
		out[device.Serial] = "none"
		if device.Result != nil {
			out[device.Serial] = *device.Result
		}
	}
	return out
}

func cause(change adeprofile.Change) string {
	if change.Cause == nil {
		return ""
	}
	return *change.Cause
}

func (c *console) events(id uuid.UUID) []string {
	c.t.Helper()
	rows, err := c.h.MigrationPool().Query(c.t.Context(), `SELECT event_type,actor_user_id,data FROM audit_events WHERE subject_id=$1 ORDER BY occurred_at,event_type`, id)
	if err != nil {
		c.t.Fatal(err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var name string
		var actor uuid.UUID
		var data []byte
		if err = rows.Scan(&name, &actor, &data); err != nil {
			c.t.Fatal(err)
		}
		if actor != c.owner {
			c.t.Errorf("%s names another actor", name)
		}
		for _, private := range []string{"constructed", "SERIAL", "Office", "PROFILE"} {
			if strings.Contains(string(data), private) {
				c.t.Errorf("%s carries %s", name, private)
			}
		}
		out = append(out, name)
	}
	if err = rows.Err(); err != nil {
		c.t.Fatal(err)
	}
	return out
}

func (c *console) saveContact(key string, value json.RawMessage, revision int64) {
	c.t.Helper()
	ctx := c.t.Context()
	pool := c.h.ApplicationPool()
	session, err := auth.NewStore(pool).AuthorizeSession(ctx,
		marker(ownerSession, int(browserauth.BrowserAuthGeneralSessionTokenBytes)),
		marker(ownerSession+1, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)), auth.GeneralSession)
	if err != nil {
		c.t.Fatal(err)
	}
	settings := runtimesettings.NewStore(pool, runtimesettings.Shipped)
	if _, err := settings.Update(ctx, session, key, value, revision); err != nil {
		c.t.Fatalf("save %s: %v", key, err)
	}
}

var bothEvents = []string{"mdm.ade-profile.change-requested", "mdm.ade-profile.change-resolved"}

func TestProfileOperationsAreServedAndDocumented(t *testing.T) {
	t.Parallel()
	c := newConsole(t, "SERIAL-A")
	doc := decode[struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}](c, c.request(ownerSession, http.MethodGet, "/api/v1/openapi.json", ""), http.StatusOK)
	for path, methods := range map[string][]string{
		"/api/v1/mdm/ade-profiles":                             {"get", "post"},
		"/api/v1/mdm/ade-profile-options/{platform}":           {"get"},
		"/api/v1/mdm/ade-profile-options/{platform}/{release}": {"get"},
		"/api/v1/mdm/ade-profile-changes/{changeId}":           {"get"},
		"/api/v1/mdm/ade-profiles/{recordId}/assignments":      {"post"},
		"/api/v1/mdm/ade-profiles/{recordId}/retirement":       {"post"},
	} {
		for _, method := range methods {
			if len(doc.Paths[path][method]) == 0 {
				t.Errorf("OpenAPI does not describe %s %s", method, path)
			}
		}
	}
	if w := c.request(0, http.MethodGet, "/api/v1/mdm/ade-profiles", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("read without a session = %d, want 401", w.Code)
	}
	const onboarding = "/api/v1/mdm/ade/onboarding"
	if w := c.request(ownerSession, http.MethodGet, onboarding, ""); w.Code != http.StatusNotFound || doc.Paths[onboarding] != nil {
		t.Error("enabling profile routes exposed token onboarding")
	}
}

// The console's definition reaches the provider through the definition service
// and reads back as a recorded profile, with the organisation's contact for the
// fields the administrator left to it.
func TestConsoleDefinesAProfileThroughTheService(t *testing.T) {
	t.Parallel()
	c := newConsole(t, "SERIAL-A")
	c.saveContact("organisation.supportEmail", json.RawMessage(`"help@example.test"`), 0)
	c.saveContact("organisation.supportPhone", json.RawMessage(`"+44 20 7946 0000"`), 0)
	id := uuid.New()
	before := c.apple.calls
	pending := decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles", definition(id, map[string]any{"supportPhoneNumber": nil})), http.StatusAccepted)
	if pending.Outcome != adeprofile.OutcomePending || pending.Started || pending.ProfileUUID != nil || c.apple.calls != before {
		t.Fatalf("a request answered before its worker called the provider, or already holds a profile: %+v", pending)
	}
	if busy := c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles", definition(uuid.New(), nil)); busy.Code != http.StatusConflict {
		t.Fatalf("a second change while one is in progress = %d %s", busy.Code, busy.Body)
	}
	// The worker sends the admitted definition, not whatever Settings says now.
	c.saveContact("organisation.supportEmail", json.RawMessage(`"later@example.test"`), 1)
	c.run(true)
	done := c.change(id)
	if done.Outcome != adeprofile.OutcomeCompleted || done.ProfileUUID == nil || *done.ProfileUUID != "PROFILE-ONE" || done.Cause != nil || len(done.Devices) != 0 {
		t.Fatalf("defined change = %+v", done)
	}
	if len(c.apple.defined) != 1 {
		t.Fatalf("the provider received %d definitions", len(c.apple.defined))
	}
	sent := c.apple.defined[0]
	for key, want := range map[string]any{"profile_name": "Office Macs", "url": deviceOrigin + "/mdm/v1/ade/enroll", "is_supervised": true, "is_mandatory": true, "is_mdm_removable": false, "await_device_configured": true, "support_email_address": "help@example.test"} {
		if sent[key] != want {
			t.Errorf("sent %s = %v, want %v", key, sent[key], want)
		}
	}
	if _, stated := sent["support_phone_number"]; stated {
		t.Error("a contact field set to none was filled")
	}
	page := c.list()
	if len(page.Profiles) != 1 || !page.Profiles[0].DefinedHere || page.Profiles[0].ProfileName != "Office Macs" || !slices.Equal(page.Profiles[0].SkipSetupItems, []string{"Siri", "FileVault"}) || page.Profiles[0].ObservedDevices != 0 {
		t.Fatalf("recorded profiles = %+v", page.Profiles)
	}
	if got := c.events(id); !slices.Equal(got, bothEvents) {
		t.Fatalf("audit events = %v", got)
	}
	// The same request again answers the same change and defines nothing more;
	// the same identifier for another request is refused.
	again := decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles", definition(id, map[string]any{"supportPhoneNumber": nil})), http.StatusAccepted)
	if again.Outcome != adeprofile.OutcomeCompleted {
		t.Fatalf("repeat = %+v", again)
	}
	if reused := c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles", definition(id, nil)); reused.Code != http.StatusConflict {
		t.Fatalf("a reused identifier = %d", reused.Code)
	}
	c.run(false)
	if len(c.apple.defined) != 1 {
		t.Fatal("a repeated request defined a second profile")
	}
}

func TestConsoleContactDefaultsRespectAuthorityAndRecordedRequests(t *testing.T) {
	t.Parallel()
	c := newConsole(t, "SERIAL-A")
	path := "/api/v1/mdm/ade-profiles"
	request := definition(uuid.New(), nil)
	decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, path, request), http.StatusAccepted)
	c.run(true)

	const private = "synthetic contact settings failure"
	c.contactErr = errors.New(private)
	if got := c.request(operatorSession, http.MethodPost, path, definition(uuid.New(), nil)); got.Code != http.StatusForbidden {
		t.Errorf("a session without write authority with contact settings unavailable = %d, want 403", got.Code)
	}
	if got := c.request(ownerSession, http.MethodPost, path, request); got.Code != http.StatusAccepted {
		t.Errorf("a repeat with contact settings unavailable = %d, want 202", got.Code)
	}
	if got := c.request(ownerSession, http.MethodPost, path, definition(uuid.New(), nil)); got.Code != http.StatusServiceUnavailable || strings.Contains(got.Body.String(), private) {
		t.Errorf("a new request did not return a redacted 503 (status %d)", got.Code)
	}
	c.run(false)
	if len(c.list().Changes) != 1 || len(c.apple.defined) != 1 || strings.Contains(c.logs.String(), private) {
		t.Fatal("contacts failure recorded or sent another definition, or leaked its cause")
	}
}

func TestConsoleRefusesAnInvalidDefinitionBeforeAnythingIsRecorded(t *testing.T) {
	t.Parallel()
	c := newConsole(t, "SERIAL-A")
	before := c.apple.calls
	refused := c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles", definition(uuid.New(), map[string]any{"isSupervised": false}))
	body := decode[map[string]any](c, refused, http.StatusBadRequest)
	if body["parameter"] != "isMdmRemovable" || !strings.Contains(body["cause"].(string), "supervision") {
		t.Fatalf("a profile that cannot be removed without supervision = %v", body)
	}
	missing := map[string]any{}
	if err := json.Unmarshal([]byte(definition(uuid.New(), nil)), &missing); err != nil {
		t.Fatal(err)
	}
	delete(missing, "isMandatory")
	withoutBoolean, err := json.Marshal(missing)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"a pane of another platform":  definition(uuid.New(), map[string]any{"skipSetupItems": []string{"SIMSetup"}}),
		"a pane of a later release":   definition(uuid.New(), map[string]any{"osMajor": 26, "skipSetupItems": []string{"LiquidGlass"}}),
		"an unknown pane":             definition(uuid.New(), map[string]any{"skipSetupItems": []string{"Unknown"}}),
		"no name":                     definition(uuid.New(), map[string]any{"profileName": ""}),
		"another enrolment URL":       definition(uuid.New(), map[string]any{"url": "https://elsewhere.example.test"}),
		"a boolean left out":          string(withoutBoolean),
		"a boolean that is null":      definition(uuid.New(), map[string]any{"isSupervised": nil}),
		"a change without identifier": definition(uuid.Nil, nil),
	} {
		if w := c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles", value); w.Code != http.StatusBadRequest {
			t.Errorf("%s = %d %s", name, w.Code, w.Body)
		}
	}
	if w := c.request(operatorSession, http.MethodPost, "/api/v1/mdm/ade-profiles", definition(uuid.New(), nil)); w.Code != http.StatusForbidden {
		t.Errorf("a session without the authority = %d", w.Code)
	}
	if w := c.request(adminSession, http.MethodGet, "/api/v1/mdm/ade-profiles", ""); w.Code != http.StatusOK {
		t.Errorf("a fleet reader = %d", w.Code)
	}
	c.run(false)
	if len(c.list().Changes) != 0 || c.apple.calls != before {
		t.Fatal("a refused definition was recorded or sent")
	}
}

// A partial assignment is never shown as a completed one, and a profile another
// server assigned stays identifiable beside it.
func TestConsoleShowsAPartialAssignmentPerDevice(t *testing.T) {
	t.Parallel()
	c := newConsole(t, "SERIAL-A", "SERIAL-B", "SERIAL-C", "SERIAL-D")
	c.apple.devices["SERIAL-D"] = "FOREIGN-PROFILE"
	c.define()
	c.apple.answers = map[string]string{"SERIAL-B": "NOT_ACCESSIBLE", "SERIAL-C": "FAILED"}
	id := uuid.New()
	decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, c.assignmentsPath(), assignment(id, "SERIAL-C", "SERIAL-A", "SERIAL-B")), http.StatusAccepted)
	c.run(true)
	partial := c.change(id)
	if partial.Outcome != adeprofile.OutcomePartial || partial.DeviceCount != 3 || partial.AssignedCount == nil || *partial.AssignedCount != 1 {
		t.Fatalf("partial change = %+v", partial.Change)
	}
	if partial.Readback == nil || partial.Readback.Current != 1 || partial.Readback.NotCurrent != 0 {
		t.Fatalf("readback = %+v", partial.Readback)
	}
	want := map[string]string{"SERIAL-A": adeprofile.ResultAssigned, "SERIAL-B": adeprofile.ResultNotAccessible, "SERIAL-C": adeprofile.ResultFailed}
	if got := results(partial); len(got) != 3 || got["SERIAL-A"] != want["SERIAL-A"] || got["SERIAL-B"] != want["SERIAL-B"] || got["SERIAL-C"] != want["SERIAL-C"] {
		t.Fatalf("device results = %v, want %v", got, want)
	}
	for _, device := range partial.Devices {
		observed := device.ObservedProfileUUID != nil && *device.ObservedProfileUUID == "PROFILE-ONE"
		if observed != (device.Serial == "SERIAL-A") || device.UnansweredRequest {
			t.Errorf("%s observed=%v unanswered=%v", device.Serial, observed, device.UnansweredRequest)
		}
	}
	page := c.list()
	if len(page.Profiles) != 1 || page.Profiles[0].ObservedDevices != 1 {
		t.Fatalf("profiles = %+v", page.Profiles)
	}
	if len(page.Unmatched) != 1 || page.Unmatched[0].ProfileUUID != "FOREIGN-PROFILE" || page.Unmatched[0].ObservedDevices != 1 {
		t.Fatalf("profiles defined elsewhere = %+v", page.Unmatched)
	}
	if got := c.events(id); !slices.Equal(got, bothEvents) {
		t.Fatalf("audit events = %v", got)
	}
	// The remaining devices, now accepted, make a completed change.
	c.apple.answers = map[string]string{}
	retry := uuid.New()
	decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, c.assignmentsPath(), assignment(retry, "SERIAL-B", "SERIAL-C")), http.StatusAccepted)
	c.run(true)
	if done := c.change(retry); done.Outcome != adeprofile.OutcomeCompleted || done.Cause != nil {
		t.Fatalf("completed change = %+v", done.Change)
	}
	// An earlier change keeps its own results.
	if got := results(c.change(id)); got["SERIAL-B"] != adeprofile.ResultNotAccessible {
		t.Fatalf("the partial change was rewritten: %v", got)
	}
}

func TestConsoleAssignmentReadbackWhenIncrementalOmitsChange(t *testing.T) {
	t.Parallel()
	c := newConsole(t, "SERIAL-A")
	c.define()
	c.apple.omitIncremental = true
	id := uuid.New()
	decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, c.assignmentsPath(), assignment(id, "SERIAL-A")), http.StatusAccepted)
	c.run(true)
	change := c.change(id)
	if change.Outcome != adeprofile.OutcomeCompleted || c.apple.assignments != 1 {
		t.Fatalf("assignment did not complete exactly once: outcome=%s calls=%d", change.Outcome, c.apple.assignments)
	}
	if change.Readback == nil || change.Readback.Current != 1 || change.Readback.NotCurrent != 0 {
		t.Fatalf("empty incremental feed left the assignment without current provider readback: %+v", change.Readback)
	}
	if len(change.Devices) != 1 || change.Devices[0].ObservedProfileUUID == nil || *change.Devices[0].ObservedProfileUUID != "PROFILE-ONE" {
		t.Fatal("the assigned profile was not observed on the device")
	}
}

func TestConsoleRefusesDevicesAndProfilesItDoesNotHold(t *testing.T) {
	t.Parallel()
	c := newConsole(t, "SERIAL-A")
	if w := c.request(ownerSession, http.MethodPost, c.assignmentsPath(), assignment(uuid.New(), "SERIAL-A")); w.Code != http.StatusNotFound {
		t.Fatalf("an unrecorded profile = %d", w.Code)
	}
	c.define()
	for name, tc := range map[string]struct {
		body string
		want int
	}{
		"an unknown device": {assignment(uuid.New(), "SERIAL-A", "SERIAL-X"), http.StatusConflict},
		"no devices":        {assignment(uuid.New()), http.StatusBadRequest},
		"the same twice":    {assignment(uuid.New(), "SERIAL-A", "SERIAL-A"), http.StatusBadRequest},
	} {
		if w := c.request(ownerSession, http.MethodPost, c.assignmentsPath(), tc.body); w.Code != tc.want {
			t.Errorf("%s = %d %s", name, w.Code, w.Body)
		}
	}
	if w := c.request(operatorSession, http.MethodPost, c.assignmentsPath(), assignment(uuid.New(), "SERIAL-A")); w.Code != http.StatusForbidden {
		t.Errorf("a session without the authority = %d", w.Code)
	}
	c.run(false)
	if c.apple.assignments != 0 {
		t.Fatal("a refused assignment was sent")
	}
}

// A lost answer is unknown, names the devices that have none, and is never sent
// again by the worker.
func TestALostAssignmentAnswerIsUnknownAndNeverRepeated(t *testing.T) {
	t.Parallel()
	c := newConsole(t, "SERIAL-A", "SERIAL-B")
	c.define()
	c.apple.failAssign = http.StatusBadGateway
	id := uuid.New()
	decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, c.assignmentsPath(), assignment(id, "SERIAL-A", "SERIAL-B")), http.StatusAccepted)
	c.run(true)
	lost := c.change(id)
	if lost.Outcome != adeprofile.OutcomeUnknown || cause(lost.Change) != adeprofile.CauseUpstream || lost.Readback != nil {
		t.Fatalf("lost change = %+v", lost.Change)
	}
	for _, device := range lost.Devices {
		if device.Result == nil || *device.Result != adeprofile.ResultUnanswered || !device.UnansweredRequest {
			t.Errorf("%+v is not shown as unanswered", device)
		}
	}
	sent := c.apple.assignments
	c.run(false)
	if c.apple.assignments != sent {
		t.Fatal("the worker sent a request with a lost answer again")
	}
	if strings.Contains(c.logs.String(), "constructed-private") {
		t.Fatal("provider text reached the log")
	}
}

// A token or account that cannot be used is found by the sync before the
// request, so no device is left with an assignment request that has no answer.
func TestAnAssignmentIsNotSentWhenTheAccountCannotBeRead(t *testing.T) {
	t.Parallel()
	c := newConsole(t, "SERIAL-A")
	c.define()
	c.apple.failSync = http.StatusForbidden
	id := uuid.New()
	decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, c.assignmentsPath(), assignment(id, "SERIAL-A")), http.StatusAccepted)
	c.run(true)
	refused := c.change(id)
	if refused.Outcome != adeprofile.OutcomeRefused || results(refused)["SERIAL-A"] != adeprofile.ResultNotSent || refused.Devices[0].UnansweredRequest {
		t.Fatalf("refused change = %+v", refused)
	}
	var intents int
	if err := c.h.MigrationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_ade_assignment_intents`).Scan(&intents); err != nil || intents != 0 || c.apple.assignments != 0 {
		t.Fatalf("intents=%d sent=%d err=%v", intents, c.apple.assignments, err)
	}
}

// Authority and account are judged again when the change is carried out.
func TestAChangeIsNotCarriedOutAfterItsAuthorityOrAccountIsGone(t *testing.T) {
	t.Parallel()
	c := newConsole(t, "SERIAL-A")
	calls := c.apple.calls
	demoted := uuid.New()
	decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles", definition(demoted, nil)), http.StatusAccepted)
	c.seed(`UPDATE access_assignments SET role='operator' WHERE user_id=$1`, c.owner)
	c.run(true)
	c.seed(`UPDATE access_assignments SET role='owner' WHERE user_id=$1`, c.owner)
	if got := c.change(demoted); got.Outcome != adeprofile.OutcomeRefused || cause(got.Change) != adeprofile.CauseAuthorityLost {
		t.Fatalf("change by a demoted administrator = %+v", got.Change)
	}
	moved := uuid.New()
	decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles", definition(moved, nil)), http.StatusAccepted)
	c.seed(`UPDATE mdm_ade_profile_changes SET server_id='another-server' WHERE id=$1`, moved)
	c.run(true)
	var outcome, why string
	if err := c.h.MigrationPool().QueryRow(t.Context(), `SELECT outcome,cause FROM mdm_ade_profile_changes WHERE id=$1`, moved).Scan(&outcome, &why); err != nil || outcome != adeprofile.OutcomeRefused || why != adeprofile.CauseAccountChanged {
		t.Fatalf("change for another account = %s/%s %v", outcome, why, err)
	}
	if c.apple.calls != calls {
		t.Fatal("the provider was called without the authority or the account")
	}
}

// A change cut off by a stopped process is recorded as unknown, and not started
// again.
func TestAnInterruptedChangeBecomesUnknown(t *testing.T) {
	t.Parallel()
	c := newConsole(t, "SERIAL-A")
	calls := c.apple.calls
	id := uuid.New()
	c.seed(`INSERT INTO mdm_ade_profile_changes(id,server_id,kind,platform,os_major,os_minor,definition,device_count,request_digest,requested_by_user_id,requested_at,started_at,outcome)
VALUES($1,$2,'define','macos',27,0,'{"profile_name":"Office Macs"}',0,sha256('request'),$3,clock_timestamp()-interval '2 hours',clock_timestamp()-interval '2 hours','pending')`, id, fixtureServer, c.owner)
	c.run(true)
	if got := c.change(id); got.Outcome != adeprofile.OutcomeUnknown || cause(got.Change) != adeprofile.CauseInterrupted || c.apple.calls != calls {
		t.Fatalf("interrupted change = %+v", got.Change)
	}
	c.run(false)
}

func TestWithoutAStoredTokenThereIsNothingToChange(t *testing.T) {
	t.Parallel()
	c := newConsole(t, "SERIAL-A")
	c.seed(`DELETE FROM mdm_instance_credentials WHERE credential_kind='ade-token'`)
	if page := c.list(); page.Status != "no-token" || len(page.Profiles) != 0 {
		t.Fatalf("page without a token = %+v", page)
	}
	w := c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles", definition(uuid.New(), nil))
	if body := decode[map[string]any](c, w, http.StatusConflict); body["error"] != "invalid-state" || !strings.Contains(body["cause"].(string), "token") {
		t.Fatalf("define without a token = %v", body)
	}
}

func TestConsoleListsThePanesOfOneRelease(t *testing.T) {
	t.Parallel()
	c := newConsole(t, "SERIAL-A")
	options := decode[adeprofile.Options](c, c.request(ownerSession, http.MethodGet, "/api/v1/mdm/ade-profile-options/macos/26.1", ""), http.StatusOK)
	if options.OSMajor != 26 || options.OSMinor != 1 || !slices.ContainsFunc(options.SetupItems, func(item adeprofile.SetupItem) bool { return item.Key == "UpdateCompleted" }) {
		t.Fatalf("options = %+v", options)
	}
	for _, path := range []string{"tvos/18.0", "macos/26", "macos/026.0", "macos/99.0"} {
		if w := c.request(ownerSession, http.MethodGet, "/api/v1/mdm/ade-profile-options/"+path, ""); w.Code != http.StatusBadRequest {
			t.Errorf("%s = %d", path, w.Code)
		}
	}
}

func TestConsoleADEWebSignIn(t *testing.T) {
	t.Parallel()
	for _, platform := range []string{"macos", "ios", "ipados"} {
		t.Run(platform, func(t *testing.T) {
			c := newConsole(t, "SERIAL-A")
			const endpoint = "/api/v1/mdm/ade-profiles"
			options := map[string]any{"platform": platform, "requireSignIn": true, "skipSetupItems": []string{}}
			if platform == "macos" {
				options["prefillPrimaryAccount"] = true
				options["lockPrimaryAccount"] = true
			}
			decode[adeprofile.Change](c, c.request(ownerSession, http.MethodPost, endpoint, definition(uuid.New(), options)), http.StatusAccepted)
			c.run(true)
			if len(c.apple.defined) != 1 || c.apple.defined[0]["configuration_web_url"] != deviceOrigin+"/mdm/v1/ade/auth" || c.apple.defined[0]["url"] != deviceOrigin+"/mdm/v1/ade/enroll" {
				t.Fatal("wrong Setup Assistant URLs")
			}
			page := c.list()
			if len(page.Profiles) != 1 || !page.Profiles[0].RequireSignIn || page.Profiles[0].PrefillPrimaryAccount != (platform == "macos") || page.Profiles[0].LockPrimaryAccount != (platform == "macos") {
				t.Fatal("sign-in policy did not round trip")
			}
			c.seed(`INSERT INTO mdm_ade_sign_in_attempts(id,server_id,serial_number,claimed_udid,profile_uuid,machineinfo_sha256,machineinfo_cms,browser_binding_sha256,state,started_at,expires_at)
 VALUES(gen_random_uuid(),$1,'SERIAL-A','UDID-A','PROFILE-ONE',sha256('cms'),'cms',sha256('browser'),'started',clock_timestamp()-interval '1 hour',clock_timestamp()-interval '30 minutes')`, fixtureServer)
			latest := func() *aderead.SignIn {
				devices := decode[aderead.Page](c, c.request(ownerSession, http.MethodGet, "/api/v1/mdm/ade-devices", ""), http.StatusOK).Devices
				if len(devices) != 1 || devices[0].SignIn == nil {
					t.Fatal("missing sign-in on ADE device")
				}
				return devices[0].SignIn
			}
			if latest().State != "abandoned" {
				t.Fatal("expired attempt not shown as abandoned")
			}
			c.seed(`INSERT INTO mdm_ade_sign_in_attempts(id,server_id,serial_number,claimed_udid,profile_uuid,machineinfo_sha256,state,failure_reason,started_at,expires_at,failed_at)
 VALUES(gen_random_uuid(),$1,'SERIAL-A','UDID-A','PROFILE-ONE',sha256('cms'),'failed','provider-cancelled',clock_timestamp(),clock_timestamp()+interval '30 minutes',clock_timestamp())`, fixtureServer)
			if got := latest(); got.State != "failed" || got.Reason == nil || *got.Reason != "provider-cancelled" {
				t.Fatal("missing latest refusal")
			}
		})
	}
}

func TestConsoleADEWebSignInDefaults(t *testing.T) {
	t.Parallel()
	c := newConsole(t, "SERIAL-A")
	c.define()
	if _, ok := c.apple.defined[0]["configuration_web_url"]; ok {
		t.Fatal("ordinary profile enables web authentication")
	}
	for _, bad := range []map[string]any{
		{"prefillPrimaryAccount": true},
		{"requireSignIn": true, "lockPrimaryAccount": true},
		{"requireSignIn": true, "isMandatory": false},
		{"requireSignIn": true, "prefillPrimaryAccount": true, "awaitDeviceConfigured": false},
	} {
		if got := c.request(ownerSession, http.MethodPost, "/api/v1/mdm/ade-profiles", definition(uuid.New(), bad)); got.Code == http.StatusAccepted {
			t.Fatal("invalid sign-in options accepted")
		}
	}
}
