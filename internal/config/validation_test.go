package config_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
)

func TestConfigurationRulesAreTypedAndValueFree(t *testing.T) {
	const seed = "synthetic-private-configuration-e3b54c"
	type refusal struct {
		key, value string
		wantKey    string
		rule       obs.Cause
		mdm        bool
		prepare    func(map[string]string)
	}
	tests := []refusal{
		{key: "BREWMDM_DATABASE_URL", value: "", rule: obs.CauseConfigRequired},
		{key: "BREWMDM_POLICY_WRAPPING_KEY", value: seed, rule: obs.CauseConfigSecret},
		{key: "BREWMDM_DEK_WRAPPING_KEY_VERSION", value: seed, rule: obs.CauseConfigInteger},
		{key: "BREWMDM_SBOM_ATTESTATION_SOURCE_ID", value: seed, rule: obs.CauseConfigUUID},
		{key: "BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT", value: seed, rule: obs.CauseConfigPath},
		{key: "BREWMDM_PUBLIC_ORIGIN", value: "http://" + seed + ".invalid", rule: obs.CauseConfigOrigin},
		{key: "BREWMDM_DATABASE_URL", value: "postgres://%" + seed, rule: obs.CauseConfigDatabaseSyntax},
		{key: "BREWMDM_DATABASE_URL", value: "https://user:" + seed + "@db.invalid/db", rule: obs.CauseConfigDatabaseScheme},
		{key: "BREWMDM_DATABASE_URL", value: "postgres:///" + seed, rule: obs.CauseConfigDatabaseIdentity},
		{key: "BREWMDM_DATABASE_URL", value: "postgres://user:" + seed + "@db.invalid/db?sslmode=disable", rule: obs.CauseConfigDatabaseTLS},
		{key: "BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION", value: "1", wantKey: "BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY", rule: obs.CauseConfigTogether},
		{key: "BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY", rule: obs.CauseConfigDistinct, prepare: func(v map[string]string) {
			v["BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY"] = v["BREWMDM_POLICY_WRAPPING_KEY"]
		}},
		{key: "BREWMDM_DEV_AUTH_CREDENTIAL_PATH", value: "/" + seed, rule: obs.CauseConfigEnablement},
		{key: "BREWMDM_DEV_AUTH_ENABLED", value: seed, rule: obs.CauseConfigBoolean},
		{key: "BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE", value: " " + seed, rule: obs.CauseConfigReference, mdm: true},
		{key: "BREWMDM_MDM_SCEP_CA_SECRET_VERSION", value: " " + seed, rule: obs.CauseConfigVersion, mdm: true},
		{key: "BREWMDM_MIGRATION_LOCK_TIMEOUT_SECONDS", value: seed, rule: obs.CauseConfigSeconds},
		{key: "BREWMDM_ADVISORY_OSV_BASE_URL", value: "https://" + seed + ".invalid", rule: obs.CauseConfigProduction, prepare: func(v map[string]string) {
			v["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "production"
		}},
		{key: "BREWMDM_MDM_ASSET_ORIGIN", rule: obs.CauseConfigHostnames, mdm: true, prepare: func(v map[string]string) { v["BREWMDM_MDM_ASSET_ORIGIN"] = v["BREWMDM_PUBLIC_ORIGIN"] }},
		{key: "BREWMDM_DEPLOYMENT_ENVIRONMENT", value: seed, rule: obs.CauseConfigChoice},
		{key: "BREWMDM_DEPLOYMENT_ENVIRONMENT", value: "preprod", rule: obs.CauseConfigChoice},
		{key: "BREWMDM_TELEMETRY_ENVIRONMENT", value: seed, rule: obs.CauseConfigChoice},
		{key: "BREWMDM_TELEMETRY_ENVIRONMENT", value: "", rule: obs.CauseConfigChoice},
		{key: "BREWMDM_FARO_COLLECTOR_URL", value: "https://faro-collector-test.grafana.net/collect/" + seed + "?", rule: obs.CauseConfigProviderURL},
		{key: "BREWMDM_FARO_REPLAY_ENABLED", value: seed, rule: obs.CauseConfigBoolean},
		{key: "BREWMDM_FARO_REPLAY_ENABLED", value: "TRUE", rule: obs.CauseConfigBoolean},
		{key: "BREWMDM_FARO_REPLAY_ENABLED", value: "", rule: obs.CauseConfigBoolean},
		{key: "BREWMDM_FARO_REPLAY_ENABLED", value: "true", rule: obs.CauseConfigEnablement},
		{key: "BREWMDM_TRACE_SAMPLE_RATIO", value: seed, rule: obs.CauseConfigUnitInterval},
		{key: "BREWMDM_RELEASE_VERSION", value: seed + "\n", rule: obs.CauseConfigExact},
		{key: "BREWMDM_ADVISORY_OSV_BASE_URL", value: "https://" + seed + ".invalid/?query=refused", rule: obs.CauseConfigProviderURL, prepare: func(v map[string]string) { v["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "test" }},
		{key: "BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY_REFERENCE", value: seed, rule: obs.CauseConfigNamespace},
		{key: "BREWMDM_MDM_CAPTURE_UNTIL", value: seed, rule: obs.CauseConfigCaptureTimestamp, mdm: true},
		{key: "BREWMDM_DEK_PREVIOUS_WRAPPING_KEY_VERSION", value: "2", rule: obs.CauseConfigKeyOrder, prepare: func(v map[string]string) { v["BREWMDM_DEK_PREVIOUS_WRAPPING_KEY"] = v["BREWMDM_DEK_WRAPPING_KEY"] }},
		{key: "BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL", value: "postgres://wrong:" + seed + "@db.invalid/db?sslmode=verify-full", rule: obs.CauseConfigReceiptAuthority},
	}
	for _, tc := range tests {
		t.Run(string(tc.rule), func(t *testing.T) {
			values := validConfiguration()
			if tc.mdm {
				for key, value := range map[string]string{ //nolint:gosec // Fixed non-production custody references, no credential values.
					"BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE": "secret://mdm/scep-ca/current", "BREWMDM_MDM_SCEP_CA_SECRET_VERSION": "version/1", "BREWMDM_MDM_ASSET_ORIGIN": "https://assets.example.test",
				} {
					values[key] = value
				}
			}
			values[tc.key] = tc.value
			if tc.prepare != nil {
				tc.prepare(values)
			}
			load := config.Load
			if strings.HasPrefix(tc.key, "BREWMDM_MDM_CAPTURE_") {
				values["BREWMDM_PUBLIC_ORIGIN"] = "https://localhost"
				load = config.LoadAsLabBuild
			}
			_, err := load(mapLookup(values))
			if err == nil {
				t.Fatal("invalid configuration accepted")
			}
			key, rule, ok := config.FailureDetails(errors.Join(errors.New("outer boundary"), err))
			wantKey := tc.wantKey
			if wantKey == "" {
				wantKey = tc.key
			}
			if !ok || string(key) != wantKey || rule != tc.rule {
				t.Fatalf("closed classification key=%q rule=%q typed=%t", key, rule, ok)
			}
			var logs bytes.Buffer
			ctx := obs.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(&logs, nil)))
			if !obs.RecordConfigurationRefusal(ctx, key, rule) {
				t.Fatal("real validator result was rejected by recorder")
			}
			obstest.AssertNoLeaks(t, logs.Bytes(), []byte(seed))
		})
	}
}
