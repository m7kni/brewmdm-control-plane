package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type lifecycleTokenFixture struct{}

func (lifecycleTokenFixture) Load(_ context.Context, c ade.CredentialCoordinates) (*ade.ServerToken, error) {
	return ade.ParseServerToken([]byte(`{"consumer_key":"constructed","consumer_secret":"constructed-secret","access_token":"constructed-access","access_secret":"constructed-access-secret","access_token_expiry":"2031-01-01T00:00:00Z"}`), c, time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
}

type lifecycleTransportFixture func(*http.Request) (*http.Response, error)

func (f lifecycleTransportFixture) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Used by the assembly fixtures below; the dispatcher test uses the concrete
// intent-owning PostgreSQL store.
type lifecycleStoreFixture struct{ profile, assignment bool }

func (s *lifecycleStoreFixture) BeginSync(context.Context, adesync.Binding) (adesync.SyncTransaction, error) {
	return nil, adesync.ErrUnavailable
}
func (s *lifecycleStoreFixture) PutProfile(_ context.Context, _ adesync.Binding, _ string, _ adesync.Target, p ade.ProfileDefinition) error {
	s.profile = p.URL == "https://control.example.invalid/mdm/v1/ade/enroll"
	return nil
}
func (s *lifecycleStoreFixture) CheckAssignment(context.Context, adesync.Binding, string, []string) error {
	if !s.profile {
		return adesync.ErrInvalid
	}
	return nil
}
func (s *lifecycleStoreFixture) SaveAssignment(_ context.Context, _ adesync.Binding, _ string, out map[string]string, _ int) error {
	s.assignment = out["PRIVATE-SERIAL"] == "NOT_ACCESSIBLE"
	return nil
}

func TestADEHostLifecycleDispatcherOffline(t *testing.T) {
	t.Parallel()
	h := testdb.StartEmpty(t)
	adeLifecycleCanonicalSchema(t, h)
	store, err := adesync.NewPostgresStore(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	client, err := ade.NewClient(ade.ClientConfig{UserAgent: "BrewMDM constructed host test", Now: func() time.Time { return time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC) }, Transport: lifecycleTransportFixture(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Header.Get("User-Agent") == "" || r.Header.Get("X-Server-Protocol-Version") != "10" {
			t.Fatal("mandatory headers absent from host call")
		}
		body := ""
		switch r.URL.Path {
		case "/session":
			body = `{"auth_session_token":"CONSTRUCTED-SESSION"}`
		case "/profile":
			var p ade.ProfileDefinition
			if json.NewDecoder(r.Body).Decode(&p) != nil || p.URL != "https://control.example.invalid/mdm/v1/ade/enroll" {
				t.Fatal("host profile URL is not frozen")
			}
			body = `{"profile_uuid":"profile"}`
		case "/profile/devices":
			body = `{"profile_uuid":"profile","devices":{"PRIVATE-SERIAL":"NOT_ACCESSIBLE"}}`
		default:
			t.Fatal("unexpected provider request")
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}, lifecycleTokenFixture{})
	if err != nil {
		t.Fatal(err)
	}
	defer client.ClearCredential()
	if err = client.BindCredential(t.Context(), ade.CredentialCoordinates{Reference: "constructed-custody", Version: "v1"}); err != nil {
		t.Fatal(err)
	}
	service, err := adesync.New(client, store, adesync.Binding{ServerID: "constructed-server", CredentialVersion: "v1"}, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "profile.json")
	if err = os.WriteFile(file, []byte(`{"profile_name":"Offline profile","skip_setup_items":["LiquidGlass"],"is_mandatory":false,"is_supervised":true,"is_mdm_removable":true,"await_device_configured":false}`), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err = executeADELifecycle(t.Context(), service, []string{"define-profile", "macos", "27.0", file}, &output); err != nil {
		t.Fatal(err)
	}
	var profileURL string
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT definition->>'url' FROM mdm_ade_profiles WHERE server_id='constructed-server' AND profile_uuid='profile'`).Scan(&profileURL); err != nil {
		t.Fatal(err)
	}
	if output.String() != "{\"profile_uuid\":\"profile\"}\n" || profileURL != "https://control.example.invalid/mdm/v1/ade/enroll" {
		t.Fatal("host define result or persistence missing")
	}
	if _, err := h.ApplicationPool().Exec(t.Context(), `INSERT INTO mdm_ade_devices(server_id,serial_number,document,effective_second,effective_nanosecond,deleted) VALUES('constructed-server','PRIVATE-SERIAL','{}',1,0,false)`); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err = executeADELifecycle(t.Context(), service, []string{"assign-profile", "profile", "PRIVATE-SERIAL"}, &output); err != nil {
		t.Fatal(err)
	}
	var assignment string
	if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT state FROM mdm_ade_profile_assignments WHERE server_id='constructed-server' AND serial_number='PRIVATE-SERIAL'`).Scan(&assignment); err != nil {
		t.Fatal(err)
	}
	if assignment != "NOT_ACCESSIBLE" || strings.Contains(output.String(), "PRIVATE-SERIAL") || output.String() != "{\"results\":{\"NOT_ACCESSIBLE\":1},\"current_readback\":{\"current\":0,\"not_current\":1},\"readback_scheduled\":false,\"readback_sync_succeeded\":false}\n" {
		t.Fatal("host terminal result was lost or serial leaked")
	}
	before := calls
	for _, args := range [][]string{nil, {"sync-devices", "token.json"}, {"assign-profile", "profile"}, {"define-profile", "macos", "27", file}, {"define-profile", "ios", "027.0", file}, {"define-profile", "other", "27.0", file}, {"unknown"}} {
		if err = executeADELifecycle(t.Context(), service, args, &output); !errors.Is(err, adesync.ErrInvalid) {
			t.Fatal("invalid lifecycle args accepted")
		}
	}
	if calls != before {
		t.Fatal("invalid operator args reached provider")
	}
}
func TestADEHostProfileRejectsAmbiguousDocuments(t *testing.T) {
	// Each document carries all four explicit booleans so it fails for the
	// ambiguity under test, not for a missing key.
	const booleans = `"is_mandatory":false,"is_supervised":true,"is_mdm_removable":true,"await_device_configured":false`
	for _, raw := range []string{`{"profile_name":"first","profile_name":"second","skip_setup_items":[],` + booleans + `}`, `{"profile_name":"P","skip_setup_items":[],"unknown":true,` + booleans + `}`, `{"profile_name":"P","skip_setup_items":[],` + booleans + `} {}`, `null`, `[]`} {
		if _, err := decodeADEHostProfile([]byte(raw)); !errors.Is(err, adesync.ErrInvalid) {
			t.Fatal("ambiguous profile input accepted")
		}
	}
	if _, err := decodeADEHostProfile([]byte(`{"profile_name":"P","skip_setup_items":[],` + booleans + `}`)); err != nil {
		t.Fatal("control document with explicit booleans refused:", err)
	}
}

func adeLifecycleCanonicalSchema(t *testing.T, h *testdb.Harness) {
	t.Helper()
	// Preserve the historical040 snapshot/digest assertions, then walk the
	// actual forward chain to current057 rather than running on missing tables.
	ledger, err := os.ReadFile("../../db/migrations/041_ade_onboarding.sql")
	if err != nil {
		t.Fatal(err)
	}
	var predecessor string
	for _, line := range strings.Split(string(ledger), "\n") {
		if strings.HasPrefix(line, "-- from-digest: ") {
			predecessor = strings.TrimPrefix(line, "-- from-digest: ")
		}
	}
	if len(predecessor) != 64 {
		t.Fatal("041 predecessor identity missing")
	}
	file, err := os.Open("../../db/migrations/snapshots/8b956323587b9e32d3377cec7b70fc6ff1558470e383ed0c44a723487647b3eb.sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	reader, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := reader.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	prior, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	source := appschema.Source{SQL: prior, Digest: sha256.Sum256(prior)}
	if source.HexDigest() != predecessor {
		t.Fatal("040 snapshot digest mismatch")
	}
	steps := fstest.MapFS{}
	paths, err := filepath.Glob("../../db/migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		name := filepath.Base(path)
		if name[:3] > "040" {
			continue
		}
		raw, err := os.ReadFile(path) // #nosec G304 -- fixed repository ledger glob.
		if err != nil {
			t.Fatal(err)
		}
		steps[name] = &fstest.MapFile{Data: raw}
	}
	source, err = appschema.WithMigrations(source, steps)
	if err != nil {
		t.Fatal(err)
	}
	if err = appschema.Apply(t.Context(), h.MigrationPool(), source); err != nil {
		t.Fatal(err)
	}
	current, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	if err = appschema.Apply(t.Context(), h.MigrationPool(), current); err != nil {
		t.Fatal(err)
	}
}

// This is the public run dispatcher, real config/app-role/envelope/custody
// assembly, real persistent store and actual local TLS HTTP transport. Missing
// main.go registration must fail; a direct helper call is not a substitute.
func TestADELifecyclePublicCustodyRuntime(t *testing.T) {
	signals := newADESignalCapture(t)
	telemetryCounts, failCollector, expectedLogCount := commandTelemetryCollector(t, signals.capture)
	h := testdb.StartEmpty(t)
	adeLifecycleCanonicalSchema(t, h)
	adeCommandEnvironment(t, h)
	process, err := config.Load(os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	// The operator uses the dedicated mail quota key, not the retired sign-in input.
	for _, key := range []string{"BREWMDM_MAGIC_LINK_DELIVERY_KEY", "BREWMDM_MAGIC_LINK_DELIVERY_KEY_VERSION"} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(config.MailQuotaKeyVersionKey, "1")
	t.Setenv(config.MailQuotaKeyKey, base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x37}, sha256.Size)))
	configurePreauthorizedEnrollmentKeys(t)
	serverID := "runtime-authenticated-server"
	calls, fullCalls, incrementalCalls, assignmentCalls, betaCalls := 0, 0, 0, 0, 0
	refetch := false
	denySync := false
	renewalFull := false
	showMissedDevice := false
	var sessionHook func()
	fixture := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("traceparent") != "" || r.Header.Get("tracestate") != "" || r.Header.Get("baggage") != "" {
			t.Error("ADE command propagated private trace context")
		}
		protocol := "10"
		if r.URL.Path == "/os-beta-enrollment/tokens" {
			protocol = "1"
		}
		if r.Host != "mdmenrollment.apple.com" || r.Header.Get("User-Agent") == "" || r.Header.Get("X-Server-Protocol-Version") != protocol {
			t.Error("runtime fixed-origin/mandatory-header contract violated")
			w.WriteHeader(400)
			return
		}
		switch r.URL.Path {
		case "/session":
			if sessionHook != nil {
				hook := sessionHook
				sessionHook = nil
				hook()
			}
			_, _ = io.WriteString(w, `{"auth_session_token":"constructed-private-session"}`)
		case "/account":
			_, _ = io.WriteString(w, `{"server_uuid":"`+serverID+`","server_name":"constructed server","admin_id":"constructed-private-hint"}`)
		case "/os-beta-enrollment/tokens":
			betaCalls++
			if r.Method != http.MethodGet || r.Header.Get("X-ADM-Auth-Session") != "constructed-private-session" {
				t.Error("scheduled catalogue did not use the authenticated ADE session")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"betaEnrollmentTokens":[{"os":"macOS","title":"Mac Pilot","token":"constructed-private-beta"}]}`)
		case "/profile":
			if r.Method != http.MethodPost {
				t.Error("runtime profile method")
				w.WriteHeader(400)
				return
			}
			var p ade.ProfileDefinition
			if json.NewDecoder(r.Body).Decode(&p) != nil || p.URL != process.PublicOrigin+"/mdm/v1/ade/enroll" {
				t.Error("runtime enrollment URL is not frozen")
				w.WriteHeader(400)
				return
			}
			_, _ = io.WriteString(w, `{"profile_uuid":"runtime-profile"}`)
		case "/server/devices":
			fullCalls++
			if renewalFull {
				renewalFull = false
			}
			extra := ""
			if showMissedDevice {
				extra = `,{"serial_number":"SYNTHETIC-MISSED","mdm_migration_deadline":"2030-02-01T00:00:00Z"}`
			}
			_, _ = io.WriteString(w, `{"cursor":"constructed-current-cursor","fetched_until":"2030-01-01T00:00:00Z","more_to_follow":false,"devices":[{"serial_number":"A"},{"serial_number":"B"},{"serial_number":"C"},{"serial_number":"D"},{"serial_number":"PRIVATE-ADE-SERIAL-123","model":"private-device-model-321"}`+extra+`]}`)
		case "/devices/sync":
			incrementalCalls++
			if denySync {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"error":"ACCESS_DENIED","private":"private-upstream-body-123"}`)
				return
			}
			if renewalFull {
				t.Error("new credential generation reused predecessor checkpoint")
			}
			var input struct {
				Cursor string `json:"cursor"`
			}
			if json.NewDecoder(r.Body).Decode(&input) != nil || input.Cursor != "constructed-current-cursor" {
				t.Error("runtime lost persisted cursor")
			}
			if refetch {
				refetch = false
				w.WriteHeader(400)
				_, _ = io.WriteString(w, `{"error":"INVALID_CURSOR"}`)
				return
			}
			_, _ = io.WriteString(w, `{"cursor":"constructed-current-cursor","fetched_until":"2030-01-01T00:00:00Z","more_to_follow":false,"devices":[]}`)
		case "/profile/devices":
			assignmentCalls++
			if r.Method != http.MethodPut {
				t.Error("runtime assignment method")
			}
			var input struct {
				ProfileUUID string   `json:"profile_uuid"`
				Devices     []string `json:"devices"`
			}
			if json.NewDecoder(r.Body).Decode(&input) != nil || input.ProfileUUID != "runtime-profile" {
				t.Error("runtime profile identity lost")
			}
			if assignmentCalls == 1 {
				if len(input.Devices) != 4 {
					t.Error("initial assignment set lost")
				}
				_, _ = io.WriteString(w, `{"profile_uuid":"runtime-profile","devices":{"A":"THROTTLED","B":"NOT_ACCESSIBLE","C":"FAILED","D":"SUCCESS"}}`)
			} else {
				if len(input.Devices) != 1 || input.Devices[0] != "A" {
					t.Error("terminal assignment retried")
				}
				var state string
				if err := h.ApplicationPool().QueryRow(r.Context(), `SELECT state FROM mdm_ade_profile_assignments WHERE server_id=$1 AND serial_number='A'`, serverID).Scan(&state); err != nil || (assignmentCalls == 2 && state != "THROTTLED") {
					t.Error("assignment result not durable before retry")
				}
				_, _ = io.WriteString(w, `{"profile_uuid":"runtime-profile","devices":{"A":"SUCCESS"}}`)
			}
		default:
			t.Error("unexpected runtime provider endpoint")
			w.WriteHeader(400)
		}
	}))
	defer fixture.Close()
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	dialer := &tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}}
	localTransport := &http.Transport{DialTLSContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "mdmenrollment.apple.com:443" {
			return nil, errors.New("local runtime fixture refused unexpected origin")
		}
		return dialer.DialContext(ctx, network, strings.TrimPrefix(fixture.URL, "https://"))
	}}
	previous := http.DefaultTransport
	http.DefaultTransport = localTransport
	t.Cleanup(func() { http.DefaultTransport = previous; localTransport.CloseIdleConnections() })
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(directory, "constructed-token.json")
	token := []byte(`{"consumer_key":"constructed-private-consumer","consumer_secret":"constructed-private-secret","access_token":"constructed-private-access","access_secret":"constructed-private-access-secret","access_token_expiry":"2031-01-01T00:00:00.123456789Z"}`)
	defer clear(token)
	if err = os.WriteFile(tokenPath, token, 0600); err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(directory, "profile.json")
	if err = os.WriteFile(profilePath, []byte(`{"profile_name":"Runtime profile","skip_setup_items":["LiquidGlass"],"is_mandatory":false,"is_supervised":true,"is_mdm_removable":true,"await_device_configured":false}`), 0600); err != nil {
		t.Fatal(err)
	}
	invoke := func(args ...string) (string, error) {
		var output, logged bytes.Buffer
		beforeCalls := calls
		beforeSpans, beforeMetrics := telemetryCounts()
		err := run(t.Context(), args, &output)
		afterSpans, afterMetrics := telemetryCounts()
		requestDelta := calls - beforeCalls
		if requestDelta < 0 || afterMetrics < beforeMetrics {
			t.Fatal("request or metric count decreased")
			return "", err
		}
		if requestDelta > 0 && (afterSpans-beforeSpans != requestDelta || afterMetrics-beforeMetrics != uint64(requestDelta)) {
			t.Fatal("command dispatcher did not export one client span and duration per actual provider request")
		}
		if err != nil {
			if !logADEOperatorFailure(&logged, args, err) {
				newStartupFailureLogger("development")(&logged, err)
			}
			if !strings.Contains(logged.String(), "operator-command failed") || strings.Contains(logged.String(), "startup failed") {
				t.Fatal("ADE failure was misclassified as daemon startup")
			}
		}
		for _, secret := range []string{"constructed-private-", "constructed-current-cursor", "consumer_key", "consumer_secret", "access_token", "access_secret", tokenPath} {
			if strings.Contains(output.String(), secret) || strings.Contains(logged.String(), secret) {
				t.Fatal("public runtime leaked private material")
			}
		}
		return output.String(), err
	}
	if out, err := invoke("mdm-import-ade", tokenPath); err != nil || out != "" {
		t.Fatal("runtime fixture import failed", err)
	}
	if out, err := invoke("mdm-ade-account"); err != nil || !strings.Contains(out, serverID) {
		t.Fatal("runtime account read failed", err)
	}
	t.Run("sync-devices-wrong-keys", func(t *testing.T) {
		ctx := t.Context()
		var anchored bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT count(DISTINCT domain) = 3 FROM public.instance_key_checks WHERE domain IN ('mail-quota', 'data-encryption', 'enrollment-lookup') AND key_version = 1`).Scan(&anchored); err != nil || !anchored {
			t.Fatal("runtime fixture lacks a stored check for the mail quota, data and lookup keys")
		}
		// Compare row contents, not just counts. Only the digest leaves Postgres.
		footprint := func() string {
			t.Helper()
			var digest string
			if err := h.AdminPool().QueryRow(ctx, `SELECT encode(sha256(convert_to(jsonb_build_array(
				(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)) FROM public.instance_key_checks r),
				(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)) FROM public.instance_dek_envelopes r),
				(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)) FROM public.mdm_instance_credentials r),
				(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)) FROM public.mdm_ade_token_custody r),
				(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)) FROM public.mdm_ade_sync_state r),
				(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)) FROM public.mdm_ade_sync_attempts r),
				(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)) FROM public.mdm_ade_sync_receipts r),
				(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)) FROM public.mdm_ade_devices r),
				(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)) FROM public.mdm_ade_device_operations r),
				(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)) FROM public.mdm_ade_bridge_observations r),
				(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)) FROM public.mdm_ade_bridge_readbacks r),
				(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)) FROM public.notification_event_records r),
				(SELECT jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)) FROM public.notification_deliveries r)
			)::text, 'UTF8')), 'hex')`).Scan(&digest); err != nil {
				t.Fatal("read durable ADE sync footprint")
			}
			return digest
		}
		beforeRows, beforeCalls := footprint(), calls
		// A wrong data key fails to open the stored envelope; the other keys
		// fail their stored check.
		const storedCheck = "the configured key could not be verified against this database"
		for _, refusal := range []struct{ setting, message string }{
			{config.MailQuotaKeyKey, storedCheck},
			{dekWrappingKeySetting, "instance data envelope did not open"},
			{lookupKeySetting, storedCheck},
		} {
			setting, message := refusal.setting, refusal.message
			t.Run(setting, func(t *testing.T) {
				t.Setenv(setting, recoveryFixtureKey(0x71))
				var output bytes.Buffer
				err := run(ctx, []string{"mdm-ade", "sync-devices"}, &output)
				key, cause, ok := config.FailureDetails(err)
				if err == nil || !ok || key != obs.ConfigurationKey(setting) || cause != obs.CauseConfigStoredKey || err.Error() != message {
					t.Errorf("sync did not return the generic stored key refusal: %v (%s, %s)", err, key, cause)
				}
				if footprint() != beforeRows {
					t.Error("wrong key changed the durable ADE sync footprint")
				}
				if calls != beforeCalls {
					t.Error("wrong key reached the fake provider")
				}
				if output.Len() != 0 {
					t.Error("wrong key wrote to stdout")
				}
			})
		}
	})
	assertSyncSummary := func(out string, mode string, reset bool, pages, devices, rows int) {
		t.Helper()
		var summary struct {
			Mode        string  `json:"mode"`
			CursorReset bool    `json:"cursor_reset_retry"`
			Pages       int     `json:"pages"`
			Devices     int     `json:"devices_seen"`
			Readbacks   int     `json:"readback_rows_written"`
			Duration    float64 `json:"duration_seconds"`
		}
		if json.Unmarshal([]byte(out), &summary) != nil || summary.Mode != mode || summary.CursorReset != reset || summary.Pages != pages || summary.Devices != devices || summary.Readbacks != rows || summary.Duration <= 0 {
			t.Fatal("incorrect bounded sync summary")
		}
	}
	if out, err := invoke("mdm-ade", "sync-devices"); err != nil {
		t.Fatal("public lifecycle registration failed", err)
	} else {
		assertSyncSummary(out, "full", false, 1, 5, 5)
	}
	if out, err := invoke("mdm-ade", "sync-devices"); err != nil {
		t.Fatal(err)
	} else {
		assertSyncSummary(out, "incremental", false, 1, 0, 0)
	}
	if fullCalls != 1 || incrementalCalls != 1 {
		t.Fatal("public runtime did not resume its persisted cursor")
	}
	refetch = true
	if out, err := invoke("mdm-ade", "sync-devices"); err != nil {
		t.Fatal(err)
	} else {
		assertSyncSummary(out, "full", true, 1, 5, 5)
	}
	signals.assertCursorRefusalAndSync(t)
	if fullCalls != 2 || incrementalCalls != 2 {
		t.Fatal("public runtime did not recover invalid cursor with full refetch")
	}
	denySync = true
	if out, err := invoke("mdm-ade", "sync-devices"); err == nil || out != "" {
		t.Fatal("denied sync did not fail closed")
	}
	denySync = false
	signals.assertDenied(t)
	if out, err := invoke("mdm-ade", "define-profile", "macos", "27.0", profilePath); err != nil || out != "{\"profile_uuid\":\"runtime-profile\"}\n" {
		t.Fatal("public profile definition failed", err)
	}
	if out, err := invoke("mdm-ade", "assign-profile", "runtime-profile", "A", "B", "C", "D"); err != nil || out != "{\"results\":{\"FAILED\":1,\"NOT_ACCESSIBLE\":1,\"SUCCESS\":2},\"current_readback\":{\"current\":0,\"not_current\":4},\"readback_scheduled\":false,\"readback_sync_succeeded\":true}\n" {
		t.Fatal("public profile assignment output/persistence failed", err)
	}
	for serial, want := range map[string]string{"A": "SUCCESS", "B": "NOT_ACCESSIBLE", "C": "FAILED", "D": "SUCCESS"} {
		var state string
		if err = h.ApplicationPool().QueryRow(t.Context(), `SELECT state FROM mdm_ade_profile_assignments WHERE server_id=$1 AND serial_number=$2`, serverID, serial).Scan(&state); err != nil || state != want {
			t.Fatal("public runtime did not persist per-device outcome")
		}
	}
	var firstVersion string
	if err = h.ApplicationPool().QueryRow(t.Context(), `SELECT secret_version_locator FROM mdm_instance_credentials WHERE credential_kind='ade-token'`).Scan(&firstVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := invoke("mdm-import-ade", tokenPath); err != nil {
		t.Fatal(err)
	}
	var secondVersion string
	if err = h.ApplicationPool().QueryRow(t.Context(), `SELECT secret_version_locator FROM mdm_instance_credentials WHERE credential_kind='ade-token'`).Scan(&secondVersion); err != nil || secondVersion == firstVersion {
		t.Fatal("runtime fixture renewal did not rotate generation")
	}
	// Profiles are SAME SERVER scoped, not generation scoped. Post-assignment
	// readback must now perform the generation's full refetch itself.
	renewalFull = true
	if _, err := invoke("mdm-ade", "assign-profile", "runtime-profile", "A"); err != nil || renewalFull {
		t.Fatal("same-server assignment did not refetch its renewed generation", err)
	}
	if _, err := invoke("mdm-ade", "sync-devices"); err != nil {
		t.Fatal("renewed generation did not resume its checkpoint", err)
	}
	// Keep the incremental checkpoint fresh while the last full baseline
	// becomes older than the shipped weekly full fetch interval.
	if _, err = h.AdminPool().Exec(t.Context(), `UPDATE mdm_ade_sync_receipts SET sync_started_at=sync_started_at-interval '8 days' WHERE server_id=$1 AND full_fetch`, serverID); err != nil {
		t.Fatal("age synthetic full baseline", err)
	}
	showMissedDevice = true
	beforeFull, beforeIncremental := fullCalls, incrementalCalls
	assertADEScheduledMaintenanceRuntime(t, process, h)
	if betaCalls != 1 {
		t.Fatal("the two maintenance replicas did not run exactly one scheduled catalogue lookup")
	}
	if fullCalls != beforeFull+1 || incrementalCalls != beforeIncremental {
		t.Fatal("registered maintenance did not reconcile the old full baseline exactly once across replicas")
	}
	var deadline string
	if err = h.ApplicationPool().QueryRow(t.Context(), `SELECT document->>'mdm_migration_deadline' FROM mdm_ade_devices WHERE server_id=$1 AND serial_number='SYNTHETIC-MISSED' AND NOT deleted`, serverID).Scan(&deadline); err != nil || deadline != "2030-02-01T00:00:00Z" {
		t.Fatal("scheduled full sync did not recover the missed device and its migration deadline", err)
	}
	if out, err := invoke("mdm-ade", "sync-devices", "--full"); err != nil {
		t.Fatal("operator full sync failed", err)
	} else {
		assertSyncSummary(out, "full", false, 1, 6, 6)
	}
	// A committed/read business result is not converted to a retry by telemetry
	// export failure, including the bounded shutdown flush.
	beforeExpectedLogs := expectedLogCount()
	failCollector(true)
	var exportFailureOutput bytes.Buffer
	if err := run(t.Context(), []string{"mdm-ade-account"}, &exportFailureOutput); err != nil || !strings.Contains(exportFailureOutput.String(), serverID) {
		t.Fatal("telemetry export failure changed command result")
	}
	failCollector(false)
	if expectedLogCount() <= beforeExpectedLogs {
		t.Fatal("missing real startup export diagnostic in OTLP logs")
	}
	// Mutate only the disposable fixture's active coordinate between session and
	// API: normal encrypted custody Load must revoke cached authority before HTTP.
	beforeAPI := fullCalls + incrementalCalls
	sessionHook = func() {
		if _, err := h.MigrationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET secret_version_locator=$1 WHERE credential_kind='ade-token'`, firstVersion); err != nil {
			t.Error("fixture coordinate mutation failed")
		}
	}
	if out, err := invoke("mdm-ade", "sync-devices"); err == nil || out != "" || fullCalls+incrementalCalls != beforeAPI {
		t.Fatal("normal custody revocation allowed another API request")
	}
	// Default-off is a real handler proof and executes before profile file I/O.
	for _, value := range os.Environ() {
		key, _, _ := strings.Cut(value, "=")
		if strings.HasPrefix(key, "BREWMDM_MDM_") && key != "BREWMDM_MDM_ENABLED" {
			t.Setenv(key, "")
			if err = os.Unsetenv(key); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Setenv("BREWMDM_MDM_ENABLED", "false")
	before := calls
	var disabledOutput bytes.Buffer
	if err = runADESyncCommand(t.Context(), []string{"define-profile", "macos", "27.0", "/never-opened/profile.json"}, &disabledOutput); err == nil || err.Error() != "MDM is disabled" || disabledOutput.Len() != 0 || calls != before {
		t.Fatal("runtime default-off ordering failed")
	}
}

type lifecycleAssemblySource struct {
	lifecycleTokenFixture
	version     string
	driftOnLoad bool
	changed     bool
	invalid     bool
}

func (s *lifecycleAssemblySource) Coordinates(context.Context) (ade.CredentialCoordinates, error) {
	version := s.version
	if s.changed {
		version = "other-generation"
	}
	return ade.CredentialCoordinates{Reference: "constructed-custody", Version: version}, nil
}
func (s *lifecycleAssemblySource) AccountMetadata(_ context.Context, c ade.CredentialCoordinates) (ade.AccountIdentity, time.Time, error) {
	if c.Version != s.version {
		return ade.AccountIdentity{}, time.Time{}, errors.New("private metadata mismatch")
	}
	if s.invalid {
		return ade.AccountIdentity{}, time.Time{}, errors.New("private metadata unavailable")
	}
	return ade.AccountIdentity{ServerUUID: "authenticated-server"}, time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC), nil
}
func (s *lifecycleAssemblySource) Load(ctx context.Context, c ade.CredentialCoordinates) (*ade.ServerToken, error) {
	token, err := s.lifecycleTokenFixture.Load(ctx, c)
	s.changed = s.driftOnLoad
	return token, err
}
func TestADELifecycleAssemblyRefusesCoordinateDriftAndInvalidMetadata(t *testing.T) {
	for _, invalid := range []bool{false, true} {
		source := &lifecycleAssemblySource{version: "v1", invalid: invalid, driftOnLoad: true}
		calls := 0
		cfg := ade.ClientConfig{UserAgent: "BrewMDM assembly fixture", Now: func() time.Time { return time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC) }, Transport: lifecycleTransportFixture(func(*http.Request) (*http.Response, error) {
			calls++
			return nil, errors.New("unexpected fixture request")
		})}
		service, cleanup, err := newADELifecycleService(t.Context(), source, cfg, &lifecycleStoreFixture{}, "https://control.example.invalid")
		if !errors.Is(err, ade.ErrCustodyUnavailable) || service != nil || cleanup != nil || calls != 0 {
			t.Fatal("assembly accepted mismatched normal-reader metadata/generation")
		}
	}
}

func TestADEProfileConnectorChecksAuthorityBeforeDispatch(t *testing.T) {
	for _, tc := range []struct {
		name string
		deny bool
	}{
		{name: "refused", deny: true},
		{name: "allowed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			denied := errors.New("synthetic authority denial")
			var requests []string
			projected := &lifecycleStoreFixture{}
			cfg := ade.ClientConfig{
				UserAgent: "BrewMDM profile assembly fixture",
				Now:       func() time.Time { return time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC) },
				Transport: lifecycleTransportFixture(func(r *http.Request) (*http.Response, error) {
					requests = append(requests, r.Method+" "+r.URL.Path)
					body := `{"profile_uuid":"synthetic-profile"}`
					if r.URL.Path == "/session" {
						body = `{"auth_session_token":"synthetic-session"}`
					}
					return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
				}),
			}
			connect := newADEProfileConnector(&lifecycleAssemblySource{version: "v1"}, cfg, projected, "https://control.example.invalid")
			checks := 0
			service, cleanup, err := connect(t.Context(), "authenticated-server", func(context.Context) error {
				checks++
				if tc.deny {
					return denied
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			id, err := service.Define(t.Context(), adesync.Target{Platform: "macos", Major: 27}, ade.ProfileDefinition{ProfileName: "Synthetic profile", IsSupervised: true})
			if tc.deny {
				var refusal *ade.ExchangeGuardDeniedError
				if !errors.As(err, &refusal) || !errors.Is(err, denied) || id != "" || checks != 1 || len(requests) != 0 || projected.profile {
					t.Fatalf("guard refusal was not terminal before transport: err=%v checks=%d calls=%d", err, checks, len(requests))
				}
				return
			}
			if err != nil || id != "synthetic-profile" || checks != 2 || strings.Join(requests, ",") != "GET /session,POST /profile" || !projected.profile {
				t.Fatalf("allowed definition did not complete through the guard: err=%v checks=%d calls=%v", err, checks, requests)
			}
		})
	}
}
