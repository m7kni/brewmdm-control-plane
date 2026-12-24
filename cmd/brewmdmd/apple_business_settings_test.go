package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

type businessFixtureTransport func(*http.Request) (*http.Response, error)

func (transport businessFixtureTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestAppleBusinessBindingIsSavedThroughSettings(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	harness := startLedgerSchemaHarness(t)
	pool := harness.ApplicationPool()
	settings := runtimeSettingsSource(pool)
	idp := newFixtureIdentityProvider(t)
	original := http.DefaultTransport
	http.DefaultTransport = idp.server.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = original })
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	process := config.Config{PublicOrigin: firstOwnerOrigin, MDM: &config.MDMConfig{}, AppleBusinessCustodyDir: t.TempDir()}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	var clients, linkedPaths []string
	requests := 0
	fixture := businessFixtureTransport(func(request *http.Request) (*http.Response, error) {
		requests++
		response := httptest.NewRecorder()
		response.Header().Set("Content-Type", "application/json")
		switch {
		case request.URL.String() == "https://account.apple.com/auth/oauth2/token" && request.Method == http.MethodPost:
			if err := request.ParseForm(); err != nil || request.PostForm.Get("client_assertion") == "" {
				t.Fatal("the production client did not send a signed assertion")
			}
			clients = append(clients, request.PostForm.Get("client_id"))
			_, _ = response.WriteString(`{"access_token":"synthetic.bearer","token_type":"Bearer","scope":"business.api","expires_in":3600}`)
		case request.URL.Host == "api-business.apple.com" && request.Method == http.MethodGet && request.Header.Get("Authorization") == "Bearer synthetic.bearer":
			if request.URL.Path != "/v1/orgDevices" {
				linkedPaths = append(linkedPaths, request.URL.Path)
			}
			_, _ = response.WriteString(`{"data":[]}`)
		default:
			t.Fatal("unexpected Apple Business fixture request")
		}
		return response.Result(), nil
	})
	start := func() (*firstOwnerConsole, *appleBusinessRuntime) {
		t.Helper()
		business, err := newAppleBusinessRuntime(ctx, process, settings, pool, &countingPublisher{}, logger, fixture)
		if err != nil {
			t.Fatal(err)
		}
		console := startFirstOwnerConsole(ctx, t, harness, idp, servingEnvironment(idp.server.URL), func(routes *httpapi.RouterConfig) {
			routes.AppleBusinessActivities = &httpapi.AppleBusinessActivityRoutesConfig{Authorize: appleBusinessAuthorizer(pool), Sessions: routes.RuntimeSettings.Sessions, ExpectedOrigin: firstOwnerOrigin, ResponseBytes: 4096}
			if business != nil {
				if err := business.wireActivities(routes.AppleBusinessActivities, settings, audit.NewPostgresAppender()); err != nil {
					t.Fatal(err)
				}
				if business.activities == nil {
					t.Fatal("the connection offers migration waves no way to ask Apple")
				}
			}
			routes.RuntimeSettings.Features = runtimeFeatureStatus(process, settings, func(context.Context) (bool, error) { return false, nil }, business)
		})
		return console, business
	}
	const activities = "/api/v1/mdm/apple-business/device-activities"
	const lookup = `{"action":"lookup","serialNumber":"SER-B"}`
	const key = "mdm.appleBusiness.binding"
	const path = "/api/v1/settings/runtime/" + key
	console, business := start()
	owner := console.signIn(oidcOnlySubject)
	checkStatus := func(want bool) {
		t.Helper()
		var state struct {
			Connected *bool `json:"connected"`
		}
		if code := console.call(owner, http.MethodPost, activities, `{"action":"status"}`, &state); code != 200 || state.Connected == nil || *state.Connected != want {
			t.Fatalf("connection status = %d, want connected %t", code, want)
		}
	}
	checkStatus(false)
	if got := console.call(owner, http.MethodPost, activities, lookup, nil); got != 503 {
		t.Fatalf("disconnected lookup = %d", got)
	}
	if business != nil || console.settings(owner).feature(t, "apple-business").State != runtimesettings.FeatureOff {
		t.Fatal("an empty setting composed an Apple Business connection")
	}
	if status := console.call(owner, http.MethodPut, path, `{"value":"server-a@../v1","expectedRevision":0}`, nil); status != http.StatusBadRequest {
		t.Fatalf("save a path as the version = %d, want 400", status)
	}
	if status := console.call(owner, http.MethodPut, path, `{"value":"server-a@v1","expectedRevision":0}`, nil); status != http.StatusOK {
		t.Fatalf("save Apple Business binding = %d, want 200", status)
	}
	if got := console.settings(owner).setting(t, key); string(got.Value) != `"server-a@v1"` || got.Revision != 1 {
		t.Fatalf("saved binding = %s at revision %d", got.Value, got.Revision)
	}
	if got := console.settings(owner).feature(t, "apple-business"); !strings.Contains(got.Detail, "Restart") {
		t.Fatalf("saved but not applied: %+v", got)
	}
	writeBusinessKey(t, process.AppleBusinessCustodyDir, "v1", "v1", "fixture-client-a")
	console.stop()
	console, business = start()
	owner = console.signIn(oidcOnlySubject)
	if business == nil {
		t.Fatal("restart did not apply the saved binding")
	}
	business.runPass(ctx)
	assertBusinessLinkage(t, business, "server-a")
	if console.settings(owner).feature(t, "apple-business").State != runtimesettings.FeatureOn {
		t.Fatal("successful sync did not make the connection ready")
	}
	checkStatus(true)
	if got := console.call(owner, http.MethodPost, activities, lookup, nil); got != 409 {
		t.Fatalf("active lookup of absent fixture = %d", got)
	}
	if status := console.call(owner, http.MethodPut, path, `{"value":"server-b@v2","expectedRevision":1}`, nil); status != http.StatusOK {
		t.Fatalf("save changed service and version = %d", status)
	}
	checkStatus(false)
	for _, body := range []string{lookup, `{"action":"assign","orgDeviceId":"dev-2","destinationServerId":"server-a","confirmed":true}`} {
		if got := console.call(owner, http.MethodPost, activities, body, nil); got != 503 {
			t.Fatalf("stale binding allowed activity: %d", got)
		}
	}
	// A pass of the old process, after the save, still attributes only to A.
	business.runPass(ctx)
	assertBusinessLinkage(t, business, "server-a")
	writeBusinessKey(t, process.AppleBusinessCustodyDir, "v2", "v1", "fixture-client-b")
	console.stop()
	console, business = start()
	owner = console.signIn(oidcOnlySubject)
	if business == nil {
		t.Fatal("restart did not apply the changed binding")
	}
	beforeMismatch := requests
	business.runPass(ctx)
	assertBusinessLinkage(t, business, "server-a")
	if requests != beforeMismatch || console.settings(owner).feature(t, "apple-business").State != runtimesettings.FeatureUnknown {
		t.Fatal("a version mismatch used the network or appeared ready")
	}
	writeBusinessKey(t, process.AppleBusinessCustodyDir, "v2", "v2", "fixture-client-b")
	business.runPass(ctx)
	assertBusinessLinkage(t, business, "server-b")
	if !slices.Equal(clients, []string{"fixture-client-a", "fixture-client-b"}) || !slices.Equal(linkedPaths, []string{
		"/v1/mdmServers/server-a/relationships/devices", "/v1/mdmServers/server-a/relationships/devices", "/v1/mdmServers/server-b/relationships/devices",
	}) || console.settings(owner).feature(t, "apple-business").State != runtimesettings.FeatureOn {
		t.Fatalf("rotation did not use the new key and server: clients %v paths %v", clients, linkedPaths)
	}
	if status := console.call(owner, http.MethodPut, path, `{"reset":true,"expectedRevision":2}`, nil); status != http.StatusOK {
		t.Fatalf("disconnect = %d", status)
	}
	console.stop()
	console, business = start()
	owner = console.signIn(oidcOnlySubject)
	read := console.settings(owner)
	if business != nil || read.feature(t, "apple-business").State != runtimesettings.FeatureOff || string(read.setting(t, key).Value) != `""` {
		t.Fatal("the disconnected binding was still active after restart")
	}
	var history string
	if err := pool.QueryRow(ctx, `SELECT string_agg(data::text, ' ') FROM audit_events WHERE event_type='settings.runtime.changed' AND data->>'key'=$1`, key).Scan(&history); err != nil || !strings.Contains(history, "server-b@v2") {
		t.Fatalf("binding metadata not audited: %v", err)
	}
	readback := console.browserRequest(owner, http.MethodGet, "/api/v1/settings/runtime", "").Body.String()
	for _, marker := range []string{process.AppleBusinessCustodyDir, "fixture-client-", "fixture-key-marker", "PRIVATE KEY"} {
		if strings.Contains(history, marker) || strings.Contains(readback, marker) {
			t.Fatal("Apple Business custody material left the private resolver")
		}
	}
}

func assertBusinessLinkage(t *testing.T, business *appleBusinessRuntime, want string) {
	t.Helper()
	var linked string
	if err := business.pool.QueryRow(t.Context(), `SELECT linkage_server_id FROM apple_business_sync_state WHERE singleton`).Scan(&linked); err != nil || linked != want {
		t.Fatalf("sync linkage = %q, want %q: %v", linked, want, err)
	}
}

func writeBusinessKey(t *testing.T, dir, filename, version, clientID string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"version": version, "clientId": clientID, "keyId": "fixture-key-marker",
		"privateKeyPem": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"expiresAt":     time.Now().UTC().AddDate(1, 0, 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, filename+".json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}
