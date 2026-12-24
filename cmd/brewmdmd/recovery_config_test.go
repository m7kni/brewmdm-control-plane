package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
)

func TestRecoveryCheckValidatesServingInputsBeforeDatabase(t *testing.T) {
	for key, value := range servingEnvironment("https://issuer.invalid") {
		t.Setenv(key, value)
	}
	// If the command reaches telemetry on the unfixed path, reject its
	// resource before constructing any exporters or opening the database.
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "invalid-fixture-attribute=value")

	for _, test := range []struct {
		name, key, value string
		unset            bool
	}{
		{"retired authentication input", "BREWMDM_DEV_AUTH_ENABLED", "", false},
		{"missing mail quota key", config.MailQuotaKeyKey, "", true},
		{"invalid OIDC callback", config.OIDCRedirectURIKey, "https://different.example.test/api/v1/auth/oidc/callback", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(test.key, test.value)
			if test.unset {
				if err := os.Unsetenv(test.key); err != nil {
					t.Fatal(err)
				}
			}
			var stdout bytes.Buffer
			key, _, ok := config.FailureDetails(run(t.Context(), []string{"recovery-check"}, &stdout))
			if !ok || string(key) != test.key || stdout.Len() != 0 {
				t.Errorf("recovery check must refuse %s before the database phase; got key %q, printed output = %t", test.key, key, stdout.Len() != 0)
			}
		})
	}
}

func TestRecoveryConfigCheckOffline(t *testing.T) {
	// Use an unresolvable issuer and the fixture's unresolvable database host.
	// Valid process inputs must pass without a database or provider running.
	packageRoot := filepath.Join(t.TempDir(), "packages")
	values := servingEnvironment("https://issuer.invalid")
	values["BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT"] = packageRoot
	for key, value := range values {
		t.Setenv(key, value)
	}
	args := []string{"recovery-check", "--config-only"}
	t.Run("valid inputs without services", func(t *testing.T) {
		var stdout bytes.Buffer
		if err := run(t.Context(), args, &stdout); err != nil {
			t.Fatalf("offline recovery configuration check refused valid process inputs: %v", err)
		}
		if stdout.String() != "recovery serving configuration inputs verified; database not checked\n" {
			t.Error("offline recovery check did not report configuration-only success")
		}
		if _, err := os.Lstat(packageRoot); !os.IsNotExist(err) {
			t.Error("offline recovery check touched the package directory")
		}
	})
	for _, test := range []struct {
		name string
		args []string
	}{
		{"unknown option", []string{"recovery-check", "--unknown"}},
		{"extra argument", []string{"recovery-check", "--config-only", "extra"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var stdout bytes.Buffer
			err := run(t.Context(), test.args, &stdout)
			if err == nil || err.Error() != "unsupported brewmdmd command" || stdout.Len() != 0 {
				t.Error("invalid recovery arguments must be rejected by the dispatcher without output")
			}
		})
	}
	for _, test := range []struct{ name, key, value string }{
		{"provider still required", config.OIDCIssuerKey, ""},
		{"callback matches serving origin", config.OIDCRedirectURIKey, "https://different.example.test/api/v1/auth/oidc/callback"},
		{"mail quota custody still required", config.MailQuotaKeyKey, ""},
		{"retired auth rejected by presence", "BREWMDM_DEV_AUTH_ENABLED", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv(test.key, test.value)
			var stdout bytes.Buffer
			key, _, ok := config.FailureDetails(run(t.Context(), args, &stdout))
			if !ok || string(key) != test.key || stdout.Len() != 0 {
				t.Errorf("offline recovery check must name %s and produce no stdout on refusal; got key %q, printed output = %t", test.key, key, stdout.Len() != 0)
			}
		})
	}
}

func TestRecoveryConfigNamesInvalidOIDCCustody(t *testing.T) {
	for key, value := range servingEnvironment("https://issuer.invalid") {
		t.Setenv(key, value)
	}
	for _, test := range []struct {
		key  string
		rule obs.Cause
	}{
		{"BREWMDM_OIDC_CLIENT_SECRET_REFERENCE", obs.CauseConfigReference},
		{"BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR", obs.CauseConfigVersion},
		{"BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE", obs.CauseConfigReference},
	} {
		t.Run(test.key, func(t *testing.T) {
			const label = "private-fixture-label"
			t.Setenv(test.key, label)
			var stdout bytes.Buffer
			err := run(t.Context(), []string{"recovery-check", "--config-only"}, &stdout)
			if !errors.Is(err, oidc.ErrStartupBindingInvalid) || stdout.Len() != 0 {
				t.Fatal("offline check must refuse an invalid binding without printing success")
			}
			for _, logFailure := range []startupFailureLogger{logStartupFailure, logVerboseStartupFailure} {
				var stderr bytes.Buffer
				logFailure(&stderr, err)
				var entry map[string]any
				if json.Unmarshal(stderr.Bytes(), &entry) != nil || bytes.Contains(stderr.Bytes(), []byte(label)) {
					t.Fatal("expected one JSON diagnostic without the supplied value")
				}
				if entry["config.key"] != test.key || entry["error.cause"] != string(test.rule) {
					t.Errorf("expected %s and %s in the startup diagnostic", test.key, test.rule)
				}
			}
		})
	}
}
