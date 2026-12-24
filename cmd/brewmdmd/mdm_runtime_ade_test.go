package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// The ADE enrolment route mounts with the issuing hierarchy, without a
// provider profile or host push topic. The retired single-profile key, while a renderer
// still sets it, starts normally with exactly one startup warning.
func TestMDMRuntimeMountsADEEnrolmentWithoutConfiguredProfile(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	harness := startLedgerSchemaHarness(t)
	const deviceOrigin = "https://devices.example.test"
	idp := newFixtureIdentityProvider(t)
	values := servingEnvironment(idp.server.URL)
	values["BREWMDM_MDM_DEVICE_ORIGIN"] = deviceOrigin
	consoleProcess, _, err := loadServingConfiguration(environmentLookup(values))
	if err != nil {
		t.Fatal(err)
	}
	poolConfig := harness.ApplicationPool().Config().Copy()
	poolConfig.MaxConns = 2
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	// The MDM fixture prepares the instance envelope before the console opens
	// it from a second pool. Both must use the same version and wrapping key.
	wrappingKey := consoleProcess.DEKWrappingKey()
	keyCustody, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: consoleProcess.DEKWrappingKeyVersion, Material: wrappingKey})
	clear(wrappingKey)
	if err != nil {
		t.Fatal(err)
	}
	var instanceID string
	if err := pool.QueryRow(ctx, "SELECT instance_id FROM brewmdm_instance_identity WHERE singleton").Scan(&instanceID); err != nil {
		t.Fatal(err)
	}
	custody, err := brewcrypto.NewInstanceDEKManager(instanceID, brewcrypto.NewEnvelopeStore(pool), keyCustody, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := custody.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	factory, err := brewcrypto.NewTxCipherFactory(instanceID, keyCustody)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(t.TempDir(), "hierarchy")
	if err := enrol.BootstrapHierarchy(directory); err != nil {
		t.Fatal(err)
	}
	const warning = "BREWMDM_MDM_ADE_PROFILE_UUID is retired and ignored"
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	for _, legacy := range []bool{false, true} {
		var logs bytes.Buffer
		slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
		process := config.Config{PublicOrigin: consoleProcess.PublicOrigin, MDM: &config.MDMConfig{LegacyADEProfileUUIDSet: legacy, SCEPCASecretReference: filepath.Join(directory, "runtime.json"), SCEPCASecretVersion: "1"}}
		if !legacy {
			process.MDM.DeviceOrigin = deviceOrigin
		}
		preparation, err := newMDMPreparations(process, pool, factory)
		if err != nil {
			t.Fatal(err)
		}
		routes, err := newMDMRuntime(process, pool, custody, preparation.core, preparation.credentials, preparation.escrow, preparation.verifier, offlinePlatformSSOFactory{})
		slog.SetDefault(previous)
		if err != nil {
			t.Fatalf("legacy=%v: startup refused: %v", legacy, err)
		}
		if routes == nil || routes.ADE == nil {
			t.Fatalf("legacy=%v: ADE enrolment route not composed without a configured profile", legacy)
		}
		if got, want := strings.Count(logs.String(), warning), map[bool]int{false: 0, true: 1}[legacy]; got != want {
			t.Fatalf("legacy=%v: %d legacy-key warnings, want %d: %s", legacy, got, want, logs.String())
		}
		// Reachability: the mounted route answers with its own refusal. An
		// empty body is refused before any MachineInfo or database work, so the
		// probe has exactly one answer: a bare 400 with no body. A 404 (route
		// not mounted), a 405 (wrong method mounted) or a 500/503 (handler
		// reached another refusal) all fail.
		router := chi.NewRouter()
		if err := httpapi.MountMDMRoutes(router, *routes); err != nil {
			t.Fatal(err)
		}
		server := httptest.NewServer(router)
		response, err := http.Post(server.URL+"/mdm/v1/ade/enroll", "application/pkcs7-signature", http.NoBody)
		server.Close()
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if readErr != nil {
			t.Fatal(readErr)
		}
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("legacy=%v: ADE enrolment route status %d, want %d", legacy, response.StatusCode, http.StatusBadRequest)
		}
		if len(body) != 0 {
			t.Fatalf("legacy=%v: ADE enrolment refusal body %q, want empty", legacy, body)
		}
		if got := response.Header.Get("Cache-Control"); got != "no-store" {
			t.Fatalf("legacy=%v: ADE enrolment Cache-Control %q, want no-store", legacy, got)
		}
		deviceHandler, err := httpapi.ComposeDeviceHostGate(router, process.MDM.DeviceOrigin, "")
		if err != nil {
			t.Fatal(err)
		}
		// The profile editor publishes its web URL on MDMDeviceOrigin(), even
		// when that means the public origin. Both requests must reach the ADE
		// handler on that origin, not another host or the SPA fallback.
		for _, path := range []string{enrol.ADEWebPath, oidc.ADECallbackPath} {
			want := http.StatusBadRequest // The start request has no MachineInfo.
			if path == oidc.ADECallbackPath {
				want = http.StatusForbidden // No browser binding.
			}
			w := httptest.NewRecorder()
			deviceHandler.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, process.MDMDeviceOrigin()+path, nil))
			if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("legacy=%v: ADE web %s status=%d cache=%q, want %d no-store", legacy, path, w.Code, w.Header().Get("Cache-Control"), want)
			}
			otherOrigin := "https://unrelated.example.test"
			if !legacy {
				otherOrigin = process.PublicOrigin
			}
			w = httptest.NewRecorder()
			deviceHandler.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, otherOrigin+path, nil))
			if w.Code != http.StatusNotFound {
				t.Errorf("legacy=%v: ADE web %s on another origin: status=%d, want 404", legacy, path, w.Code)
			}
		}
		if !legacy {
			assertPlatformSSOSettingsReachDeviceOrigin(ctx, t, deviceOrigin, routes, pool, idp, values)
		} else if routes.ADEPlatformSSOStart != nil || routes.ADEPlatformSSOCallback != nil {
			t.Fatal("Platform SSO browser routes must not fall back to the console origin")
		}
	}
}

// A stale reference must never make the fixture contact an identity provider.
type offlinePlatformSSOFactory struct{}

func (offlinePlatformSSOFactory) SignInConfigured(context.Context) (bool, error) {
	return false, oidc.ErrUnavailable
}

func (offlinePlatformSSOFactory) Active(context.Context) (oidc.HTTPAuthentication, error) {
	return nil, oidc.ErrUnavailable
}

func assertPlatformSSOSettingsReachDeviceOrigin(ctx context.Context, t *testing.T, deviceOrigin string, routes *httpapi.MDMRoutesConfig, pool *pgxpool.Pool, idp *fixtureIdentityProvider, values map[string]string) {
	t.Helper()
	// Use the serving OIDC composition and its real session and double-submit
	// CSRF cookies, not a separate fixture authorisation path for Settings.
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	transport := http.DefaultTransport
	http.DefaultTransport = idp.server.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = transport })
	console := startFirstOwnerConsoleWithPool(ctx, t, pool.Config().Copy(), idp, values, func(config *httpapi.RouterConfig) {
		config.MDM = routes
	})
	probe := func(origin, path string, want int) {
		t.Helper()
		w := console.record(httptest.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil))
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("Platform SSO: status=%d cache=%q, want %d no-store", w.Code, w.Header().Get("Cache-Control"), want)
		}
	}
	start := enrol.PlatformSSOAuthenticatePath + strings.Repeat("A", 43)
	probe(deviceOrigin, start, http.StatusForbidden)
	probe(firstOwnerOrigin, start, http.StatusNotFound)
	owner := console.signIn(oidcOnlySubject)
	save := func(key string, value any) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"value": value, "expectedRevision": 0})
		if err != nil {
			t.Fatal(err)
		}
		if status := console.call(owner, http.MethodPut, "/api/v1/settings/runtime/"+key, string(raw), nil); status != http.StatusOK {
			t.Fatalf("saving %s through Settings: status=%d", key, status)
		}
	}
	// A saved selection cannot be used with incomplete provider settings.
	save(runtimesettings.PlatformSSOProfiles.Key(), []string{uuid.NewString()})
	probe(deviceOrigin, start, http.StatusServiceUnavailable)
	save(runtimesettings.PlatformSSOTenant.Key(), uuid.NewString())
	save(runtimesettings.PlatformSSOProfileURL.Key(), "https://assets.example.test/setup.mobileconfig")
	save(runtimesettings.PlatformSSOManifestURL.Key(), "https://assets.example.test/setup.plist")
	// The same running server now gets past configuration and rejects the
	// stale reference and missing callback proof on the real handlers.
	probe(deviceOrigin, start, http.StatusForbidden)
	probe(deviceOrigin, oidc.PlatformSSOCallbackPath, http.StatusForbidden)
}
