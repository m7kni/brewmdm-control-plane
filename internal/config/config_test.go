package config_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestLoadRequiresDatabaseAuthoritiesWithoutLeakingValues(t *testing.T) {
	t.Parallel()

	sentinelAuthority := databaseAuthority("brewmdm_app", "do-not-print", "example.invalid", "")
	_, err := config.Load(func(key string) (string, bool) {
		if key == "BREWMDM_DATABASE_URL" {
			return sentinelAuthority, true
		}
		return "", false
	})
	if err == nil {
		t.Fatal("Load() error = nil, want missing migration database authority")
	}
	if strings.Contains(err.Error(), sentinelAuthority) || strings.Contains(err.Error(), "do-not-print") {
		t.Fatalf("Load() error leaked configuration secret: %q", err)
	}
}

func TestLoadAcceptsStrictCompleteConfiguration(t *testing.T) {
	t.Parallel()

	values := validConfiguration()

	got, err := config.Load(func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got.HTTPAddr != values["BREWMDM_HTTP_ADDR"] || got.PublicOrigin != values["BREWMDM_PUBLIC_ORIGIN"] || got.WebAuthnRPID != "control.example.test" || got.ReleaseVersion != values["BREWMDM_RELEASE_VERSION"] || got.EndpointUpdatePackageRoot != values["BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT"] {
		t.Fatalf("Load() = %#v", got)
	}
	if got.DevAuthEnabled || got.DevAuthCredentialPath != "" || got.DevAuthOwnerUserID != "" {
		t.Fatalf("development authentication was not refused by default: %#v", got)
	}
	if got.NonProductionOIDCSeed != nil {
		t.Fatalf("OIDC seed was not absent by default: %#v", got.NonProductionOIDCSeed)
	}
	if !got.OIDCCustodyConfigured() {
		t.Fatal("complete OIDC custody configuration = false")
	}
}

func TestPreauthorizedEnrollmentLookupKeyConfigurationIsPairedAndRedacted(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	disabled, err := config.Load(mapLookup(values))
	if err != nil {
		t.Fatalf("Load() without lookup pair: %v", err)
	}
	if disabled.PreauthorizedEnrollmentConfigured() || disabled.PreauthorizedEnrollmentLookupKeyVersion != 0 || disabled.PreauthorizedEnrollmentLookupKey() != nil {
		t.Fatalf("unconfigured lookup pair was enabled: version=%d key=%x", disabled.PreauthorizedEnrollmentLookupKeyVersion, disabled.PreauthorizedEnrollmentLookupKey())
	}

	key := bytes.Repeat([]byte{0x4d}, sha256.Size)
	encoded := base64.RawURLEncoding.EncodeToString(key)
	values["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION"] = "7"
	values["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY"] = encoded
	loaded, err := config.Load(mapLookup(values))
	if err != nil {
		t.Fatalf("Load() with lookup pair: %v", err)
	}
	if !loaded.PreauthorizedEnrollmentConfigured() || loaded.PreauthorizedEnrollmentLookupKeyVersion != 7 || !bytes.Equal(loaded.PreauthorizedEnrollmentLookupKey(), key) {
		t.Fatalf("lookup pair was not retained: configured=%t version=%d key-len=%d", loaded.PreauthorizedEnrollmentConfigured(), loaded.PreauthorizedEnrollmentLookupKeyVersion, len(loaded.PreauthorizedEnrollmentLookupKey()))
	}
	copyOfKey := loaded.PreauthorizedEnrollmentLookupKey()
	copyOfKey[0] ^= 0xff
	if bytes.Equal(copyOfKey, loaded.PreauthorizedEnrollmentLookupKey()) {
		t.Fatal("lookup key accessor returned mutable custody material")
	}
	formatted := fmt.Sprintf("%+v", loaded)
	if strings.Contains(formatted, encoded) || strings.Contains(formatted, string(key)) {
		t.Fatalf("formatted configuration leaked lookup key material: %q", formatted)
	}
	previous := bytes.Repeat([]byte{0x3d}, sha256.Size)
	values["BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY_VERSION"] = "6"
	values["BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY"] = base64.RawURLEncoding.EncodeToString(previous)
	loaded, err = config.Load(mapLookup(values))
	if err != nil || loaded.PreauthorizedEnrollmentPreviousLookupKeyVersion != 6 || !bytes.Equal(loaded.PreauthorizedEnrollmentPreviousLookupKey(), previous) {
		t.Fatalf("retained lookup key was not loaded: version=%d err=%v", loaded.PreauthorizedEnrollmentPreviousLookupKeyVersion, err)
	}
	for _, missing := range []string{"BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY_VERSION", "BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY"} {
		candidate := make(map[string]string, len(values))
		for key, value := range values {
			candidate[key] = value
		}
		delete(candidate, missing)
		if _, err := config.Load(mapLookup(candidate)); err == nil {
			t.Fatalf("Load() accepted incomplete retained lookup key after removing %s", missing)
		}
	}

	for _, missing := range []string{"BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION", "BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY"} {
		candidate := validConfiguration()
		candidate["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION"] = "7"
		candidate["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY"] = encoded
		delete(candidate, missing)
		if _, err := config.Load(mapLookup(candidate)); err == nil {
			t.Fatalf("Load() accepted unpaired lookup setting after removing %s", missing)
		}
	}
	for _, version := range []string{"", "0", "01", "+7", "32768", "65536"} {
		candidate := validConfiguration()
		candidate["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION"] = version
		candidate["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY"] = encoded
		if _, err := config.Load(mapLookup(candidate)); err == nil {
			t.Fatalf("Load() accepted invalid lookup version %q", version)
		}
	}
	for _, material := range []string{base64.StdEncoding.EncodeToString(key), base64.RawURLEncoding.EncodeToString(key[:31]), "lookup-key-not-base64"} {
		candidate := validConfiguration()
		candidate["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION"] = "7"
		candidate["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY"] = material
		if _, err := config.Load(mapLookup(candidate)); err == nil || strings.Contains(err.Error(), material) {
			t.Fatalf("lookup material %q accepted or leaked: %v", material, err)
		}
	}
}

func TestPreauthorizedEnrollmentCustodyRejectsReusedRotationMaterial(t *testing.T) {
	t.Parallel()
	shared := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x6a}, sha256.Size))
	for _, test := range []struct {
		name    string
		prepare func(map[string]string)
	}{
		{name: "lookup rotation", prepare: func(values map[string]string) {
			values["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION"] = "7"
			values["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY"] = shared
			values["BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY_VERSION"] = "6"
			values["BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY"] = shared
		}},
		{name: "policy and lookup", prepare: func(values map[string]string) {
			values["BREWMDM_POLICY_WRAPPING_KEY"] = shared
			values["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION"] = "7"
			values["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY"] = shared
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			values := validConfiguration()
			test.prepare(values)
			if _, err := config.Load(mapLookup(values)); err == nil || strings.Contains(err.Error(), shared) {
				t.Fatalf("Load() accepted or leaked reused custody material: %v", err)
			}
		})
	}
}

func TestLoadIgnoresRetiredIntuneEnvironment(t *testing.T) {
	t.Parallel()
	values := validConfiguration()
	const (
		oldEnabled  = "BREWMDM_EXTERNAL_DEVICE_METADATA_ENABLED"
		oldMaterial = "BREWMDM_EXTERNAL_DEVICE_METADATA_SECRET_MATERIAL"
	)
	values[oldEnabled] = "not a valid enablement value"
	values[oldMaterial] = "not a valid credential encoding"
	loaded, err := config.Load(mapLookup(values))
	if err != nil || !slices.Equal(loaded.RetiredKeysSet, []string{oldEnabled, oldMaterial}) {
		t.Fatalf("Intune environment should only be reported by name: %v, %v", loaded.RetiredKeysSet, err)
	}
}

func TestLoadNonProductionOIDCSeedRequiresExactCompleteNamedConfiguration(t *testing.T) {
	t.Parallel()
	values := validConfiguration()
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_ENABLED"] = "true"
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_ISSUER"] = "https://issuer.example.test/tenant"
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_CLIENT_ID"] = "client-id"
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_REDIRECT_URI"] = "https://control.example.test/api/v1/oidc/callback"
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_OWNER_SUBJECT"] = "named-subject"
	got, err := config.Load(mapLookup(values))
	if err != nil || got.NonProductionOIDCSeed == nil || got.NonProductionOIDCSeed.OwnerSubject != "named-subject" {
		t.Fatalf("Load() seed = %#v, %v", got.NonProductionOIDCSeed, err)
	}
	delete(values, "BREWMDM_NONPRODUCTION_OIDC_SEED_OWNER_SUBJECT")
	if _, err := config.Load(mapLookup(values)); err == nil {
		t.Fatal("Load() accepted unnamed OIDC seed")
	}
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_OWNER_SUBJECT"] = "named-subject"
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "production"
	if _, err := config.Load(mapLookup(values)); err == nil {
		t.Fatal("Load() accepted seed in production")
	}
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "development"
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_ENABLED"] = "false"
	if _, err := config.Load(mapLookup(values)); err == nil {
		t.Fatal("Load() accepted explicit false seed enablement")
	}
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_ENABLED"] = "true"
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_OWNER_SUBJECT"] = " named-subject"
	if _, err := config.Load(mapLookup(values)); err == nil {
		t.Fatal("Load() accepted whitespace-padded Owner subject")
	}
}

func TestLoadDefaultsLogLevelToInfo(t *testing.T) {
	t.Parallel()

	got, err := config.Load(mapLookup(validConfiguration()))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got.LogLevel != slog.LevelInfo {
		t.Fatalf("LogLevel = %v, want %v", got.LogLevel, slog.LevelInfo)
	}
}

// Regression: catches a configuration loader that leaves the liveness
// detector threshold as an unconfigured literal or accepts a zero threshold.
func TestLoadConfiguresMigrationBounds(t *testing.T) {
	t.Parallel()
	values := validConfiguration()
	loaded, err := config.Load(mapLookup(values))
	if err != nil || loaded.MigrationLockTimeout != 5*time.Second || loaded.MigrationStatementTimeout != 60*time.Second || loaded.MigrationApplyTimeout != 120*time.Second {
		t.Fatalf("default migration bounds: lock=%s statement=%s apply=%s err=%v", loaded.MigrationLockTimeout, loaded.MigrationStatementTimeout, loaded.MigrationApplyTimeout, err)
	}
	values["BREWMDM_MIGRATION_LOCK_TIMEOUT_SECONDS"] = "10"
	values["BREWMDM_MIGRATION_STATEMENT_TIMEOUT_SECONDS"] = "180"
	values["BREWMDM_MIGRATION_APPLY_TIMEOUT_SECONDS"] = "600"
	loaded, err = config.Load(mapLookup(values))
	if err != nil || loaded.MigrationLockTimeout != 10*time.Second || loaded.MigrationStatementTimeout != 180*time.Second || loaded.MigrationApplyTimeout != 600*time.Second {
		t.Fatalf("configured migration bounds: lock=%s statement=%s apply=%s err=%v", loaded.MigrationLockTimeout, loaded.MigrationStatementTimeout, loaded.MigrationApplyTimeout, err)
	}
}

func TestLoadRejectsInvalidMigrationBounds(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"BREWMDM_MIGRATION_LOCK_TIMEOUT_SECONDS", "BREWMDM_MIGRATION_STATEMENT_TIMEOUT_SECONDS", "BREWMDM_MIGRATION_APPLY_TIMEOUT_SECONDS"} {
		for _, value := range []string{"", "0", "-1", "1.5", "01", " 5", "9223372037", "18446744073709551616"} {
			t.Run(key+"/"+value, func(t *testing.T) {
				values := validConfiguration()
				values[key] = value
				if _, err := config.Load(mapLookup(values)); err == nil {
					t.Fatal("Load accepted invalid migration bound")
				}
			})
		}
	}
}

func TestLoadAcceptsClosedLogLevelVocabulary(t *testing.T) {
	t.Parallel()

	for value, want := range map[string]slog.Level{
		"debug": slog.LevelDebug,
		"info":  slog.LevelInfo,
		"warn":  slog.LevelWarn,
		"error": slog.LevelError,
	} {
		value, want := value, want
		t.Run(value, func(t *testing.T) {
			t.Parallel()
			values := validConfiguration()
			values["BREWMDM_LOG_LEVEL"] = value

			got, err := config.Load(mapLookup(values))
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if got.LogLevel != want {
				t.Fatalf("LogLevel = %v, want %v", got.LogLevel, want)
			}
		})
	}
}

func TestLoadRejectsUnknownLogLevel(t *testing.T) {
	t.Parallel()

	for _, value := range []string{"", "DEBUG", "warning", " info"} {
		value := value
		t.Run(fmt.Sprintf("%q", value), func(t *testing.T) {
			t.Parallel()
			values := validConfiguration()
			values["BREWMDM_LOG_LEVEL"] = value

			if _, err := config.Load(mapLookup(values)); err == nil {
				t.Fatalf("Load() accepted BREWMDM_LOG_LEVEL=%q", value)
			}
		})
	}
}

func TestLoadTraceSampleRatioDefaultsToOne(t *testing.T) {
	t.Parallel()

	got, err := config.Load(mapLookup(validConfiguration()))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got.TraceSampleRatio != 1 {
		t.Fatalf("TraceSampleRatio = %v, want 1", got.TraceSampleRatio)
	}
}

func TestLoadAcceptsTraceSampleRatioFromZeroToOne(t *testing.T) {
	t.Parallel()

	for value, want := range map[string]float64{"0": 0, "0.25": 0.25, "1": 1, "1.0": 1, "0.000": 0} {
		value, want := value, want
		t.Run(value, func(t *testing.T) {
			t.Parallel()
			values := validConfiguration()
			values["BREWMDM_TRACE_SAMPLE_RATIO"] = value

			got, err := config.Load(mapLookup(values))
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if got.TraceSampleRatio != want {
				t.Fatalf("TraceSampleRatio = %v, want %v", got.TraceSampleRatio, want)
			}
		})
	}
}

func TestLoadRejectsTraceSampleRatioOutsideUnitInterval(t *testing.T) {
	t.Parallel()

	for _, value := range []string{"-1", "1.5", "2", "1.0001", "abc", "", " 0.5", "0.5 ", "+0.5", ".5", "1e-1", "0x1p-1", "NaN", "Inf", "0.5\n"} {
		value := value
		t.Run(fmt.Sprintf("%q", value), func(t *testing.T) {
			t.Parallel()
			values := validConfiguration()
			values["BREWMDM_TRACE_SAMPLE_RATIO"] = value

			_, err := config.Load(mapLookup(values))
			if err == nil {
				t.Fatalf("Load() accepted BREWMDM_TRACE_SAMPLE_RATIO=%q", value)
			}
			key, rule, ok := config.FailureDetails(err)
			if !ok || key != "BREWMDM_TRACE_SAMPLE_RATIO" || rule != obs.CauseConfigUnitInterval {
				t.Fatalf("classification key=%q rule=%q typed=%t", key, rule, ok)
			}
			if value != "" && strings.Contains(err.Error(), value) {
				t.Fatalf("error repeats the supplied value: %q", err)
			}
		})
	}
}

func TestLoadRequiresCanonicalEndpointUpdatePackageRootWithoutLeakingIt(t *testing.T) {
	t.Parallel()

	for name, packageRoot := range map[string]string{
		"relative":        "endpoint-updates",
		"not canonical":   "/var/lib/brewmdm/../endpoint-updates",
		"filesystem root": "/",
		"NUL":             "/var/lib/brewmdm/endpoint-updates\x00sentinel-do-not-print",
	} {
		name, packageRoot := name, packageRoot
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			values := validConfiguration()
			values["BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT"] = packageRoot

			_, err := config.Load(mapLookup(values))
			if err == nil {
				t.Fatal("Load() error = nil, want invalid endpoint-update package root refused")
			}
			if strings.Contains(err.Error(), packageRoot) || strings.Contains(err.Error(), "sentinel-do-not-print") {
				t.Fatalf("Load() error leaked endpoint-update package root: %q", err)
			}
		})
	}
}

func TestLoadRequiresEndpointUpdatePackageRoot(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	delete(values, "BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT")

	if _, err := config.Load(mapLookup(values)); err == nil {
		t.Fatal("Load() error = nil, want missing endpoint-update package root")
	}
}

func TestLoadReportsRetiredMailInputsWithoutParsingThem(t *testing.T) {
	t.Parallel()
	values := validConfiguration()
	keys := []string{"BREWMDM_CF_EMAIL_API_TOKEN", "BREWMDM_EMAIL_ENABLED", "BREWMDM_NOTIFICATION_EMAIL_RECIPIENT_PATH", "BREWMDM_NOTIFICATION_SLACK_DESTINATION_PATH"}
	for _, key := range keys {
		values[key] = "invalid former input"
	}
	got, err := config.Load(mapLookup(values))
	if err != nil || !slices.Equal(got.RetiredKeysSet, keys) {
		t.Fatalf("startup did not ignore and report retired mail input keys: %v", err)
	}
}

func TestLoadAdvisoryProviderConfigurationDefaultsAndOverrides(t *testing.T) {
	t.Parallel()
	values := validConfiguration()
	loaded, err := config.Load(mapLookup(values))
	wantDefaults := config.AdvisoryConfig{
		OSVBaseURL:  config.DefaultAdvisoryOSVBaseURL,
		NVDBaseURL:  config.DefaultAdvisoryNVDBaseURL,
		EPSSBaseURL: config.DefaultAdvisoryEPSSBaseURL,
		KEVBaseURL:  config.DefaultAdvisoryKEVBaseURL,
	}
	if err != nil || loaded.Advisory != wantDefaults {
		t.Fatalf("default advisory config = %#v, %v", loaded.Advisory, err)
	}
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "test"
	values["BREWMDM_ADVISORY_OSV_BASE_URL"] = "https://osv.example.test"
	values["BREWMDM_ADVISORY_NVD_BASE_URL"] = "https://nvd.example.test"
	values["BREWMDM_ADVISORY_EPSS_BASE_URL"] = "https://epss.example.test/data/v1/epss"
	values["BREWMDM_ADVISORY_KEV_BASE_URL"] = "https://kev.example.test/feed.json"
	loaded, err = config.Load(mapLookup(values))
	wantOverrides := config.AdvisoryConfig{OSVBaseURL: values["BREWMDM_ADVISORY_OSV_BASE_URL"], NVDBaseURL: values["BREWMDM_ADVISORY_NVD_BASE_URL"], EPSSBaseURL: values["BREWMDM_ADVISORY_EPSS_BASE_URL"], KEVBaseURL: values["BREWMDM_ADVISORY_KEV_BASE_URL"]}
	if err != nil || loaded.Advisory != wantOverrides {
		t.Fatalf("overridden advisory config = %#v, %v", loaded.Advisory, err)
	}
}

func TestLoadRejectsAdvisoryBaseURLOverridesOutsideStaging(t *testing.T) {
	t.Parallel()
	for _, environment := range []string{"development", "production"} {
		t.Run(environment, func(t *testing.T) {
			t.Parallel()
			values := validConfiguration()
			values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = environment
			values["BREWMDM_ADVISORY_OSV_BASE_URL"] = "https://osv.example.test"
			_, err := config.Load(mapLookup(values))
			if err == nil || !strings.Contains(err.Error(), "BREWMDM_ADVISORY_OSV_BASE_URL is permitted only in the staging environment") {
				t.Fatalf("non-staging override error = %v", err)
			}
		})
	}
}

func TestLoadRejectsEmptyDevAuthEnablementInsteadOfInferringIt(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	values["BREWMDM_DEV_AUTH_ENABLED"] = ""

	if _, err := config.Load(mapLookup(values)); err == nil {
		t.Fatal("Load() error = nil, want empty development authentication enablement refused")
	}
}

func TestLoadRequiresCredentialPathWhenDevAuthIsEnabled(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	values["BREWMDM_DEV_AUTH_ENABLED"] = "true"

	if _, err := config.Load(mapLookup(values)); err == nil {
		t.Fatal("Load() error = nil, want enabled development authentication without credential path refused")
	}
}

func TestLoadRejectsCredentialPathWhenDevAuthIsDisabled(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	values["BREWMDM_DEV_AUTH_CREDENTIAL_PATH"] = "/run/brewmdm/dev-auth"

	if _, err := config.Load(mapLookup(values)); err == nil {
		t.Fatal("Load() error = nil, want development credential path without enablement refused")
	}
}

func TestLoadRejectsRelativeDevAuthCredentialPath(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	values["BREWMDM_DEV_AUTH_ENABLED"] = "true"
	values["BREWMDM_DEV_AUTH_CREDENTIAL_PATH"] = "dev-auth-credential"

	if _, err := config.Load(mapLookup(values)); err == nil {
		t.Fatal("Load() error = nil, want relative development credential path refused")
	}
}

func TestLoadRejectsNonCanonicalAbsoluteDevAuthCredentialPath(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	enableDevAuth(values)
	values["BREWMDM_DEV_AUTH_CREDENTIAL_PATH"] = "/run/../tmp/dev-auth-credential"

	if _, err := config.Load(mapLookup(values)); err == nil {
		t.Fatal("Load() error = nil, want non-canonical development credential path refused")
	}
}

func TestLoadRequiresOwnerUserIDWhenDevAuthIsEnabled(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	values["BREWMDM_DEV_AUTH_ENABLED"] = "true"
	values["BREWMDM_DEV_AUTH_CREDENTIAL_PATH"] = "/run/brewmdm/dev-auth"

	if _, err := config.Load(mapLookup(values)); err == nil {
		t.Fatal("Load() error = nil, want enabled development authentication without Owner user ID refused")
	}
}

func TestLoadRejectsOwnerUserIDWhenDevAuthIsDisabled(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	values["BREWMDM_DEV_AUTH_OWNER_USER_ID"] = "11111111-1111-4111-8111-111111111111"

	if _, err := config.Load(mapLookup(values)); err == nil {
		t.Fatal("Load() error = nil, want development Owner user ID without enablement refused")
	}
}

func TestLoadRejectsDevAuthInProductionEnvironment(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	enableDevAuth(values)
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "production"

	if _, err := config.Load(mapLookup(values)); err == nil {
		t.Fatal("Load() error = nil, want development authentication in production refused")
	}
}

func TestLoadRejectsDevAuthForPublicOrigin(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	enableDevAuth(values)
	values["BREWMDM_PUBLIC_ORIGIN"] = "https://control.example.test"

	if _, err := config.Load(mapLookup(values)); err == nil {
		t.Fatal("Load() error = nil, want development authentication for public origin refused")
	}
}

func TestLoadAcceptsExplicitDevAuthForLocalAndTailnetOrigins(t *testing.T) {
	t.Parallel()

	for _, origin := range []string{"https://localhost", "https://100.64.1.2", "https://control.example-tailnet.ts.net"} {
		origin := origin
		t.Run(origin, func(t *testing.T) {
			t.Parallel()
			values := validConfiguration()
			enableDevAuth(values)
			values["BREWMDM_PUBLIC_ORIGIN"] = origin
			got, err := config.Load(mapLookup(values))
			if err != nil {
				t.Fatalf("Load() error = %v", err)
			}
			if !got.DevAuthEnabled || got.DevAuthCredentialPath != values["BREWMDM_DEV_AUTH_CREDENTIAL_PATH"] || got.DevAuthOwnerUserID != values["BREWMDM_DEV_AUTH_OWNER_USER_ID"] {
				t.Fatalf("development authentication configuration = enabled=%t path=%q owner=%q", got.DevAuthEnabled, got.DevAuthCredentialPath, got.DevAuthOwnerUserID)
			}
		})
	}
}

func TestLoadRejectsNonCanonicalDevAuthOwnerUserID(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	enableDevAuth(values)
	values["BREWMDM_DEV_AUTH_OWNER_USER_ID"] = "11111111-1111-4111-8111-11111111111A"

	if _, err := config.Load(mapLookup(values)); err == nil {
		t.Fatal("Load() error = nil, want non-canonical development Owner user ID refused")
	}
}

func TestLoadRejectsNilDevAuthOwnerUserID(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	enableDevAuth(values)
	values["BREWMDM_DEV_AUTH_OWNER_USER_ID"] = "00000000-0000-0000-0000-000000000000"

	if _, err := config.Load(mapLookup(values)); err == nil {
		t.Fatal("Load() error = nil, want nil development Owner user ID refused")
	}
}

func TestLoadOwnsOIDCSecretsWithoutPrintableMaterial(t *testing.T) {
	t.Parallel()
	values := validConfiguration()
	got, err := config.Load(mapLookup(values))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	for name, material := range map[string][]byte{
		"OIDCClientSecretMaterial": got.OIDCClientSecretMaterial(),
		"OIDCAttemptKey":           got.OIDCAttemptKey(),
	} {
		if len(material) == 0 {
			t.Fatalf("%s is empty", name)
		}
		material[0] ^= 0xff
		var second []byte
		switch name {
		case "OIDCClientSecretMaterial":
			second = got.OIDCClientSecretMaterial()
		case "OIDCAttemptKey":
			second = got.OIDCAttemptKey()
		}
		if bytes.Equal(material, second) {
			t.Fatalf("%s returned mutable configuration storage", name)
		}
	}
	formatted := fmt.Sprintf("%+v", got)
	for _, key := range []string{"BREWMDM_OIDC_CLIENT_SECRET_MATERIAL", "BREWMDM_OIDC_ATTEMPT_KEY"} {
		if strings.Contains(formatted, values[key]) {
			t.Fatalf("formatted configuration leaked %s", key)
		}
	}
}

func TestLoadOwnsCanonicalPolicyWrappingKeyWithoutPrintableMaterial(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	encoded := values["BREWMDM_POLICY_WRAPPING_KEY"]
	got, err := config.Load(mapLookup(values))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	first := got.PolicyWrappingKey()
	if len(first) != sha256.Size {
		t.Fatalf("PolicyWrappingKey() length = %d", len(first))
	}
	first[0] ^= 0xff
	if bytes.Equal(first, got.PolicyWrappingKey()) {
		t.Fatal("PolicyWrappingKey() returned mutable configuration storage")
	}
	formatted := fmt.Sprintf("%+v", got)
	if strings.Contains(formatted, encoded) || strings.Contains(formatted, string(got.PolicyWrappingKey())) {
		t.Fatalf("formatted configuration leaked wrapping key material: %q", formatted)
	}
}

func TestLoadOwnsVersionedDEKWrappingKeyWithoutPrintableMaterial(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	encoded := values["BREWMDM_DEK_WRAPPING_KEY"]
	got, err := config.Load(mapLookup(values))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got.DEKWrappingKeyVersion != 1 {
		t.Fatalf("DEKWrappingKeyVersion = %d, want 1", got.DEKWrappingKeyVersion)
	}
	first := got.DEKWrappingKey()
	if len(first) != sha256.Size {
		t.Fatalf("DEKWrappingKey() length = %d", len(first))
	}
	first[0] ^= 0xff
	if bytes.Equal(first, got.DEKWrappingKey()) {
		t.Fatal("DEKWrappingKey() returned mutable configuration storage")
	}
	formatted := fmt.Sprintf("%+v", got)
	if strings.Contains(formatted, encoded) || strings.Contains(formatted, string(got.DEKWrappingKey())) {
		t.Fatalf("formatted configuration leaked DEK wrapping key material: %q", formatted)
	}
}

func TestLoadOwnsIndependentSBOMAttestationWrappingKeyWithoutPrintableMaterial(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	encoded := values["BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY"]
	got, err := config.Load(mapLookup(values))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got.SBOMAttestationSourceID != values["BREWMDM_SBOM_ATTESTATION_SOURCE_ID"] {
		t.Fatalf("SBOMAttestationSourceID = %q", got.SBOMAttestationSourceID)
	}
	if got.SBOMAttestationWrappingKeyReference != values["BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY_REFERENCE"] {
		t.Fatalf("SBOMAttestationWrappingKeyReference = %q", got.SBOMAttestationWrappingKeyReference)
	}
	first := got.SBOMAttestationWrappingKey()
	if len(first) != sha256.Size {
		t.Fatalf("SBOMAttestationWrappingKey() length = %d", len(first))
	}
	if bytes.Equal(first, got.PolicyWrappingKey()) || bytes.Equal(first, got.DEKWrappingKey()) {
		t.Fatal("SBOM attestation wrapping key reused an existing custody domain")
	}
	first[0] ^= 0xff
	if bytes.Equal(first, got.SBOMAttestationWrappingKey()) {
		t.Fatal("SBOMAttestationWrappingKey() returned mutable configuration storage")
	}
	formatted := fmt.Sprintf("%+v", got)
	if strings.Contains(formatted, encoded) || strings.Contains(formatted, string(got.SBOMAttestationWrappingKey())) {
		t.Fatalf("formatted configuration leaked SBOM attestation wrapping key material: %q", formatted)
	}
}

func TestLoadRejectsInvalidSBOMAttestationCustodyWithoutLeakingMaterial(t *testing.T) {
	t.Parallel()

	for name, mutate := range map[string]func(map[string]string){
		"source": func(values map[string]string) { values["BREWMDM_SBOM_ATTESTATION_SOURCE_ID"] = "not-a-uuid" },
		"reference": func(values map[string]string) {
			values["BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY_REFERENCE"] = "policy/key"
		},
		"material": func(values map[string]string) { values["BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY"] += "=" },
		"policy-reuse": func(values map[string]string) {
			values["BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY"] = values["BREWMDM_POLICY_WRAPPING_KEY"]
		},
		"dek-reuse": func(values map[string]string) {
			values["BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY"] = values["BREWMDM_DEK_WRAPPING_KEY"]
		},
	} {
		name, mutate := name, mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			values := validConfiguration()
			mutate(values)
			secret := values["BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY"]
			_, err := config.Load(mapLookup(values))
			if err == nil {
				t.Fatal("Load() accepted invalid SBOM attestation custody")
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("Load() error leaked SBOM attestation material: %q", err)
			}
		})
	}
}

func TestLoadRefusesAnAllZeroSBOMAttestationSourceID(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	values["BREWMDM_SBOM_ATTESTATION_SOURCE_ID"] = "00000000-0000-0000-0000-000000000000"
	_, err := config.Load(mapLookup(values))
	if err == nil {
		t.Fatal("Load() accepted an all-zero SBOM attestation source ID")
	}
	if !strings.Contains(err.Error(), "BREWMDM_SBOM_ATTESTATION_SOURCE_ID") || !strings.Contains(err.Error(), "all zero") {
		t.Fatalf("Load() error = %q, want it to name the setting and the all-zero value", err)
	}
}

func TestLoadRequiresCanonicalAbsoluteSBOMValidatorPaths(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	got, err := config.Load(mapLookup(values))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	for name, path := range map[string]string{
		"Java":           got.JavaExecutablePath,
		"Jena SHACL":     got.JenaSHACLPath,
		"SPDX tools JAR": got.SPDXToolsJARPath,
	} {
		if !strings.HasPrefix(path, "/") {
			t.Fatalf("%s path = %q, want absolute", name, path)
		}
	}
	for key, invalid := range map[string]string{
		"BREWMDM_JAVA_EXECUTABLE_PATH": "/opt/validators/../java",
		"BREWMDM_JENA_SHACL_PATH":      "/",
		"BREWMDM_SPDX_TOOLS_JAR_PATH":  "/opt/validators/tools.jar\nother",
	} {
		values := validConfiguration()
		values[key] = invalid
		if _, err := config.Load(mapLookup(values)); err == nil {
			t.Fatalf("Load() accepted %s=%q", key, invalid)
		}
	}
}

func TestLoadOwnsOptionalPreviousDEKWrappingKeyForMonotonicRotation(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	values["BREWMDM_DEK_WRAPPING_KEY_VERSION"] = "2"
	values["BREWMDM_DEK_PREVIOUS_WRAPPING_KEY_VERSION"] = "1"
	values["BREWMDM_DEK_PREVIOUS_WRAPPING_KEY"] = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x4b}, sha256.Size))
	got, err := config.Load(mapLookup(values))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	version, first, ok := got.PreviousDEKWrappingKey()
	if !ok || version != 1 || len(first) != sha256.Size {
		t.Fatalf("PreviousDEKWrappingKey() = version=%d bytes=%d ok=%t", version, len(first), ok)
	}
	first[0] ^= 0xff
	_, second, secondOK := got.PreviousDEKWrappingKey()
	if !secondOK || bytes.Equal(first, second) {
		t.Fatal("PreviousDEKWrappingKey() returned mutable configuration storage")
	}
	formatted := fmt.Sprintf("%+v", got)
	if strings.Contains(formatted, values["BREWMDM_DEK_PREVIOUS_WRAPPING_KEY"]) || strings.Contains(formatted, string(second)) {
		t.Fatalf("formatted configuration leaked previous DEK wrapping key material: %q", formatted)
	}
}

func TestLoadRejectsIncompleteOrNonMonotonicPreviousDEKWrappingKey(t *testing.T) {
	t.Parallel()

	for _, mutate := range []func(map[string]string){
		func(values map[string]string) { values["BREWMDM_DEK_PREVIOUS_WRAPPING_KEY_VERSION"] = "1" },
		func(values map[string]string) { values["BREWMDM_DEK_PREVIOUS_WRAPPING_KEY"] = wrappingKeyValue() },
		func(values map[string]string) {
			values["BREWMDM_DEK_PREVIOUS_WRAPPING_KEY_VERSION"] = values["BREWMDM_DEK_WRAPPING_KEY_VERSION"]
			values["BREWMDM_DEK_PREVIOUS_WRAPPING_KEY"] = wrappingKeyValue()
		},
	} {
		values := validConfiguration()
		mutate(values)
		if _, err := config.Load(mapLookup(values)); err == nil {
			t.Fatal("Load() accepted an incomplete or non-monotonic previous DEK wrapping key")
		}
	}
}

func TestLoadRejectsNonCanonicalPolicyWrappingKeyWithoutLeakingIt(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	secret := values["BREWMDM_POLICY_WRAPPING_KEY"] + "="
	values["BREWMDM_POLICY_WRAPPING_KEY"] = secret
	_, err := config.Load(mapLookup(values))
	if err == nil {
		t.Fatal("Load() accepted a padded policy wrapping key")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("Load() error leaked wrapping key: %q", err)
	}
}

func TestLoadRejectsNonCanonicalOrNonHTTPSPublicOrigin(t *testing.T) {
	t.Parallel()

	for _, origin := range []string{
		"http://control.example.test",
		"https://control.example.test/",
		"https://user@control.example.test",
		"https://control.example.test/path",
		"https://control.example.test?query=value",
		"https://CONTROL.example.test",
		"https://control.example.test:443",
	} {
		origin := origin
		t.Run(origin, func(t *testing.T) {
			t.Parallel()
			values := validConfiguration()
			values["BREWMDM_PUBLIC_ORIGIN"] = origin
			if _, err := config.Load(mapLookup(values)); err == nil {
				t.Fatalf("Load() accepted public origin %q", origin)
			}
		})
	}
}

func TestLoadRejectsDatabaseURLThatCannotVerifyServerIdentity(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	values["BREWMDM_DATABASE_URL"] = databaseAuthority("brewmdm_app", "sentinel", "db.invalid", "disable")
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "production"

	_, err := config.Load(func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	})
	if err == nil {
		t.Fatal("Load() error = nil, want TLS validation failure")
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("Load() error leaked configuration secret: %q", err)
	}
}

func TestLoadAllowsLocalComposePostgreSQLWithoutTLSOnlyInDevelopment(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	values["BREWMDM_DATABASE_URL"] = databaseAuthority("brewmdm_app", "sentinel", "postgres", "disable")
	values["BREWMDM_MIGRATION_DATABASE_URL"] = databaseAuthority("brewmdm_migration", "sentinel", "postgres", "disable")
	values["BREWMDM_HTTP_ADDR"] = "0.0.0.0:8080"
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "development"

	if _, err := config.Load(func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}); err != nil {
		t.Fatalf("Load() local development error = %v", err)
	}
}

func TestMDMAssetOriginConfiguration(t *testing.T) {
	t.Parallel()
	base := mdmConfiguration()
	loaded, err := config.Load(mapLookup(base))
	if err != nil || loaded.MDM == nil || loaded.MDM.AssetOrigin != "https://assets.example.test" {
		t.Fatalf("Load() MDM asset origin = %#v, %v", loaded.MDM, err)
	}
	for name, mutate := range map[string]func(map[string]string){
		"explicitly empty": func(values map[string]string) { values["BREWMDM_MDM_ASSET_ORIGIN"] = "" },
		"noncanonical":     func(values map[string]string) { values["BREWMDM_MDM_ASSET_ORIGIN"] = "https://Assets.example.test" },
		"same hostname":    func(values map[string]string) { values["BREWMDM_MDM_ASSET_ORIGIN"] = values["BREWMDM_PUBLIC_ORIGIN"] },
	} {
		t.Run(name, func(t *testing.T) {
			values := make(map[string]string, len(base))
			for key, value := range base {
				values[key] = value
			}
			mutate(values)
			if _, err := config.Load(mapLookup(values)); err == nil {
				t.Fatal("Load() error = nil, want refusal")
			}
		})
	}
	assetOnly := validConfiguration()
	assetOnly["BREWMDM_MDM_ASSET_ORIGIN"] = "https://assets.example.test"
	loaded, err = config.Load(mapLookup(assetOnly))
	if err != nil || loaded.MDM == nil || loaded.MDM.AssetOrigin != assetOnly["BREWMDM_MDM_ASSET_ORIGIN"] || loaded.MDM.SCEPCASecretReference != "" {
		t.Fatalf("asset origin did not survive incomplete host setup: %v", err)
	}
}

func validConfiguration() map[string]string {
	return map[string]string{ //nolint:gosec // fixed non-production fixtures exercise strict secret decoding
		"BREWMDM_DATABASE_URL":                            databaseAuthority("brewmdm_app", "sentinel", "db.invalid", "verify-full"),
		"BREWMDM_MIGRATION_DATABASE_URL":                  databaseAuthority("brewmdm_migration", "sentinel", "db.invalid", "verify-full"),
		"BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL":        databaseAuthority("brewmdm_receipt_maintenance", "receipt-sentinel", "db.invalid", "verify-full"),
		"BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT":            "/var/lib/brewmdm/endpoint-updates",
		"BREWMDM_HTTP_ADDR":                               "127.0.0.1:8080",
		"BREWMDM_PUBLIC_ORIGIN":                           "https://control.example.test",
		"BREWMDM_RELEASE_VERSION":                         "dev-test",
		"BREWMDM_DEPLOYMENT_ENVIRONMENT":                  "test",
		"BREWMDM_POLICY_WRAPPING_KEY":                     wrappingKeyValue(),
		"BREWMDM_DEK_WRAPPING_KEY_VERSION":                "1",
		"BREWMDM_DEK_WRAPPING_KEY":                        wrappingKeyValue(),
		"BREWMDM_SBOM_ATTESTATION_SOURCE_ID":              "11111111-2222-4333-8444-555555555555",
		"BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY_REFERENCE": "brewmdm.sbom-attestation/1/test",
		"BREWMDM_SBOM_ATTESTATION_WRAPPING_KEY":           base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x6b}, sha256.Size)),
		"BREWMDM_JAVA_EXECUTABLE_PATH":                    "/opt/brewmdm/sbom-validators/jdk/bin/java",
		"BREWMDM_JENA_SHACL_PATH":                         "/opt/brewmdm/sbom-validators/jena/bin/shacl",
		"BREWMDM_SPDX_TOOLS_JAR_PATH":                     "/opt/brewmdm/sbom-validators/tools-java/tools-java-2.0.4-jar-with-dependencies.jar",
		"BREWMDM_OIDC_CLIENT_SECRET_REFERENCE":            "secret://oidc/primary",
		"BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR":      "version/1",
		"BREWMDM_OIDC_CLIENT_SECRET_MATERIAL":             base64.RawURLEncoding.EncodeToString([]byte("test-client-secret")),
		"BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE":              "attempt-key://oidc/primary/version/1",
		"BREWMDM_OIDC_ATTEMPT_KEY":                        wrappingKeyValue(),
	}
}

func wrappingKeyValue() string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, sha256.Size))
}

func mapLookup(values map[string]string) config.LookupEnv {
	return func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}
}

func enableDevAuth(values map[string]string) {
	values["BREWMDM_DEV_AUTH_ENABLED"] = "true"
	values["BREWMDM_DEV_AUTH_CREDENTIAL_PATH"] = "/run/brewmdm/dev-auth"
	values["BREWMDM_DEV_AUTH_OWNER_USER_ID"] = "11111111-1111-4111-8111-111111111111"
	values["BREWMDM_PUBLIC_ORIGIN"] = "https://localhost"
}

func databaseAuthority(user, password, host, sslMode string) string {
	query := ""
	if sslMode != "" {
		query = "?sslmode=" + sslMode
	}
	return fmt.Sprintf("postgres://%s:%s@%s/brewmdm%s", user, password, host, query)
}

// The maintenance cadence and batch overrides moved to runtime settings
// (#1691): an environment that still sets them, even with values the old
// bounds refused, starts the server and is ignored.
func TestLoadIgnoresTheRetiredMaintenanceEnvironmentOverrides(t *testing.T) {
	t.Parallel()
	values := validConfiguration()
	for _, key := range []string{
		"BREWMDM_TRANSIENT_CADENCE_SECONDS", "BREWMDM_TRANSIENT_BATCH_SIZE",
		"BREWMDM_INVITATION_CADENCE_SECONDS", "BREWMDM_INVITATION_BATCH_SIZE",
		"BREWMDM_QUOTA_CADENCE_SECONDS", "BREWMDM_QUOTA_BATCH_SIZE",
	} {
		values[key] = "0"
	}
	// Each key is looked up once, to report it: a loader that read its value
	// would look it up again.
	lookups := map[string]int{}
	loaded, err := config.Load(func(key string) (string, bool) {
		lookups[key]++
		return mapLookup(values)(key)
	})
	if err != nil {
		t.Fatalf("Load() with the retired overrides set error = %v", err)
	}
	want := []string{
		"BREWMDM_INVITATION_BATCH_SIZE", "BREWMDM_INVITATION_CADENCE_SECONDS",
		"BREWMDM_QUOTA_BATCH_SIZE", "BREWMDM_QUOTA_CADENCE_SECONDS",
		"BREWMDM_TRANSIENT_BATCH_SIZE", "BREWMDM_TRANSIENT_CADENCE_SECONDS",
	}
	if !slices.Equal(loaded.RetiredKeysSet, want) {
		t.Fatalf("reported retired keys = %v, want %v", loaded.RetiredKeysSet, want)
	}
	for _, key := range want {
		if lookups[key] != 1 {
			t.Errorf("%s was looked up %d times, want once, to report it", key, lookups[key])
		}
	}
}
