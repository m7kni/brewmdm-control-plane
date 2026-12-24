package main

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestServingCommandRefusesDevelopmentEnablementBeforePublishing(t *testing.T) {
	const key = "BREWMDM_DEV_AUTH_ENABLED"
	path := filepath.Join(t.TempDir(), "development-credential")
	t.Setenv("BREWMDM_DEV_AUTH_CREDENTIAL_PATH", path)
	for _, value := range []string{"", "false", "true"} {
		t.Setenv(key, value)
		if err := run(t.Context(), nil, io.Discard); err == nil || err.Error() != key+" is retired and must be unset" {
			t.Fatalf("the serving command did not refuse the retired enablement key by presence: %v", err)
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("retired development enablement published credential state")
		}
	}
}

func TestServingCommandRefusesAllRetiredHumanInputsByPresence(t *testing.T) {
	for _, key := range []string{
		"BREWMDM_DEV_AUTH_ENABLED", "BREWMDM_DEV_AUTH_CREDENTIAL_PATH", "BREWMDM_DEV_AUTH_OWNER_USER_ID",
		"BREWMDM_NONPRODUCTION_OIDC_SEED_ENABLED", "BREWMDM_NONPRODUCTION_OIDC_SEED_ISSUER", "BREWMDM_NONPRODUCTION_OIDC_SEED_CLIENT_ID",
		"BREWMDM_NONPRODUCTION_OIDC_SEED_REDIRECT_URI", "BREWMDM_NONPRODUCTION_OIDC_SEED_OWNER_SUBJECT",
		"BREWMDM_MAGIC_LINK_DELIVERY_DATABASE_URL", "BREWMDM_MAGIC_LINK_DELIVERY_KEY", "BREWMDM_MAGIC_LINK_DELIVERY_KEY_VERSION",
		"BREWMDM_MAGIC_LINK_ROOT_KEY", "BREWMDM_MAGIC_LINK_KEY_VERSION",
	} {
		t.Run(key, func(t *testing.T) {
			values := servingEnvironment("https://issuer.example.test")
			values[key] = ""
			if _, _, err := loadServingConfiguration(environmentLookup(values)); err == nil || err.Error() != key+" is retired and must be unset" {
				t.Fatalf("retired input was not rejected by key presence: %v", err)
			}
		})
	}
}

func TestServingCommandDoesNotOfferNativeBootstrap(t *testing.T) {
	t.Setenv("BREWMDM_DATABASE_URL", "")
	if err := run(t.Context(), []string{"bootstrap"}, io.Discard); err == nil || err.Error() != "unsupported brewmdmd command" {
		t.Fatalf("native bootstrap reached command configuration instead of being unsupported: %v", err)
	}
}
