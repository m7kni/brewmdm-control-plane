package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAssetServiceConfigurationRefusesInvalidInputs(t *testing.T) {
	databaseURL := (&url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword("brewmdm_mdm_assets", "test-password"),
		Host:     "db.example.test",
		Path:     "/brewmdm",
		RawQuery: "sslmode=verify-full",
	}).String()
	base := map[string]string{
		"BREWMDM_MDM_ASSET_ADDR":          "0.0.0.0:8081",
		"BREWMDM_DATABASE_URL":            databaseURL,
		"BREWMDM_DEPLOYMENT_ENVIRONMENT":  "stage",
		"BREWMDM_RELEASE_VERSION":         "test",
		"BREWMDM_MDM_ASSET_ORIGIN":        "https://assets.example.test",
		"BREWMDM_MDM_ASSET_KEY_REFERENCE": "/run/brewmdm/mdm-asset-key",
	}
	lookup := func(values map[string]string) func(string) (string, bool) {
		return func(key string) (string, bool) { value, ok := values[key]; return value, ok }
	}
	if _, err := loadConfiguration(lookup(base)); err != nil {
		t.Fatalf("loadConfiguration() error = %v", err)
	}
	for _, address := range []string{"", ":8081", "localhost:8081", "0.0.0.0:0", "0.0.0.0:70000", "0.0.0.0:nope"} {
		values := make(map[string]string, len(base))
		for key, value := range base {
			values[key] = value
		}
		values["BREWMDM_MDM_ASSET_ADDR"] = address
		if _, err := loadConfiguration(lookup(values)); err == nil {
			t.Fatalf("loadConfiguration() accepted address %q", address)
		}
	}
	loaded, err := loadConfiguration(lookup(base))
	if err != nil || loaded.assetOrigin != base["BREWMDM_MDM_ASSET_ORIGIN"] || loaded.assetKeyReference != base["BREWMDM_MDM_ASSET_KEY_REFERENCE"] {
		t.Fatal("stage asset listener did not retain its configured origin and key reference")
	}
	for _, absent := range []string{"BREWMDM_MDM_ASSET_ORIGIN", "BREWMDM_MDM_ASSET_ADDR", "BREWMDM_MDM_ASSET_KEY_REFERENCE"} {
		missing := make(map[string]string, len(base))
		for key, value := range base {
			if key != absent {
				missing[key] = value
			}
		}
		if _, err := loadConfiguration(lookup(missing)); err == nil || !strings.Contains(err.Error(), absent) {
			t.Fatalf("loadConfiguration() without %s error = %v", absent, err)
		}
	}
	for _, reference := range []string{"", "mdm-asset-key", "/run/brewmdm/other-key", "{\"current\":{}}"} {
		base["BREWMDM_MDM_ASSET_KEY_REFERENCE"] = reference
		if _, err := loadConfiguration(lookup(base)); err == nil || err.Error() != "BREWMDM_MDM_ASSET_KEY_REFERENCE is invalid" {
			t.Fatal("asset listener did not refuse an invalid key reference")
		}
	}
	base["BREWMDM_MDM_ASSET_KEY_REFERENCE"] = "/run/brewmdm/mdm-asset-key"
	for _, origin := range []string{"", " https://assets.example.test", "http://assets.example.test", "https://assets.example.test/", "https://assets.example.test:443", "https://ASSETS.example.test", "https://user@assets.example.test", "https://assets.example.test/mdm", "https://assets.example.test?x=1", "assets.example.test"} {
		values := make(map[string]string, len(base))
		for key, value := range base {
			values[key] = value
		}
		values["BREWMDM_MDM_ASSET_ORIGIN"] = origin
		if _, err := loadConfiguration(lookup(values)); err == nil || !strings.Contains(err.Error(), "BREWMDM_MDM_ASSET_ORIGIN") {
			t.Fatalf("loadConfiguration() accepted asset origin %q: %v", origin, err)
		}
	}
}

func TestTrustedMDMContentHandlerRoutesProfilesWithoutExposingFallback(t *testing.T) {
	assets := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusTeapot) })
	profiles := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusNoContent) })
	const authority = "assets.example.test"
	const profilePath = "/mdm/v1/profiles/11111111-1111-4111-8111-111111111111"
	const assetPath = "/mdm/v1/assets/11111111-1111-4111-8111-111111111111"
	handler := trustedMDMContentHandler{authority: authority, assets: assets, profiles: profiles}
	for _, candidate := range []struct {
		name, host, path string
		want             int
	}{
		{"profile", authority, profilePath, http.StatusNoContent},
		{"asset", authority, assetPath, http.StatusTeapot},
		{"unknown namespace", authority, "/other", http.StatusBadRequest},
		{"wrong profile host", "device.example.test", profilePath, http.StatusBadRequest},
		{"wrong asset host", "device.example.test", assetPath, http.StatusBadRequest},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "https://"+candidate.host+candidate.path, nil)
			request.Header.Set("X-Forwarded-Host", authority)
			request.Header.Set("Forwarded", "host="+authority)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != candidate.want || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" || response.Body.Len() != 0 {
				t.Fatalf("status=%d want=%d; missing privacy headers or non-empty body", response.Code, candidate.want)
			}
		})
	}
}

func TestAssetServiceConfigurationRequiresDedicatedDatabaseRole(t *testing.T) {
	for _, databaseURL := range []string{
		"postgres://brewmdm_app:test-password@db.example.test/brewmdm?sslmode=verify-full",                                    // #nosec G101 -- inert test fixture.
		"postgres://brewmdm_mdm_assets:test-password@db.example.test/brewmdm?sslmode=verify-full&user=brewmdm_app",            // #nosec G101 -- inert test fixture.
		"postgres://brewmdm_mdm_assets:test-password@db.example.test/brewmdm?sslmode=verify-full&service=assets",              // #nosec G101 -- inert test fixture.
		"postgres://brewmdm_mdm_assets:test-password@db.example.test/brewmdm?sslmode=verify-full&servicefile=%2Ftmp%2Fassets", // #nosec G101 -- inert test fixture.
	} {
		base := map[string]string{
			"BREWMDM_MDM_ASSET_ADDR":          "0.0.0.0:8081",
			"BREWMDM_MDM_ASSET_ORIGIN":        "https://assets.example.test",
			"BREWMDM_DATABASE_URL":            databaseURL,
			"BREWMDM_MDM_ASSET_KEY_REFERENCE": "/run/brewmdm/mdm-asset-key",
			"BREWMDM_DEPLOYMENT_ENVIRONMENT":  "stage",
			"BREWMDM_RELEASE_VERSION":         "test",
		}
		lookup := func(key string) (string, bool) { value, ok := base[key]; return value, ok }
		if _, err := loadConfiguration(lookup); err == nil {
			t.Fatalf("loadConfiguration() accepted database URL %q", databaseURL)
		}
	}
}
