package config_test

import (
	"bytes"
	"encoding/base64"
	"strconv"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

var oidcCustodyKeys = []string{
	"BREWMDM_OIDC_CLIENT_SECRET_REFERENCE",
	"BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR",
	"BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE",
	"BREWMDM_OIDC_CLIENT_SECRET_MATERIAL",
	"BREWMDM_OIDC_ATTEMPT_KEY",
}

func TestLoadOIDCCustodyAcceptsOnlyAbsentOrCompletePresenceMasks(t *testing.T) {
	t.Parallel()

	for mask := 0; mask < 1<<len(oidcCustodyKeys); mask++ {
		mask := mask
		t.Run(maskName(mask), func(t *testing.T) {
			values := validConfiguration()
			complete := make(map[string]string, len(oidcCustodyKeys))
			for index, key := range oidcCustodyKeys {
				complete[key] = values[key]
				delete(values, key)
				if mask&(1<<index) != 0 {
					values[key] = complete[key]
				}
			}

			loaded, err := config.Load(mapLookup(values))
			switch mask {
			case 0:
				if err != nil {
					t.Fatalf("Load() absent OIDC custody error = %v", err)
				}
				if loaded.OIDCCustodyConfigured() || loaded.OIDCClientSecretReference != "" || loaded.OIDCClientSecretVersionLocator != "" || loaded.OIDCAttemptKeyReference != "" {
					t.Fatalf("absent OIDC custody configuration = %#v", loaded)
				}
				if loaded.OIDCClientSecretMaterial() != nil || loaded.OIDCAttemptKey() != nil {
					t.Fatal("absent OIDC custody exposed non-nil accessors")
				}
			case (1 << len(oidcCustodyKeys)) - 1:
				if err != nil {
					t.Fatalf("Load() complete OIDC custody error = %v", err)
				}
				if !loaded.OIDCCustodyConfigured() {
					t.Fatal("complete OIDC custody configuration = false")
				}
				if !bytes.Equal(loaded.OIDCClientSecretMaterial(), mustDecode(t, complete["BREWMDM_OIDC_CLIENT_SECRET_MATERIAL"])) || !bytes.Equal(loaded.OIDCAttemptKey(), mustDecode(t, complete["BREWMDM_OIDC_ATTEMPT_KEY"])) {
					t.Fatal("complete OIDC custody material was not retained")
				}
			default:
				if err == nil {
					t.Fatalf("Load() accepted partial OIDC custody mask %05b", mask)
				}
			}
		})
	}
}

func TestLoadOIDCCustodyRejectsPresentEmptyValues(t *testing.T) {
	t.Parallel()

	for _, key := range oidcCustodyKeys {
		key := key
		t.Run(key, func(t *testing.T) {
			values := validConfiguration()
			values[key] = ""
			if _, err := config.Load(mapLookup(values)); err == nil {
				t.Fatalf("Load() accepted present-but-empty %s", key)
			}
		})
	}
}

func TestLoadOIDCCustodySnapshotsEachEnvironmentLookupOnce(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	calls := make(map[string]int, len(oidcCustodyKeys))
	loaded, err := config.Load(func(key string) (string, bool) {
		for _, oidcKey := range oidcCustodyKeys {
			if key == oidcKey {
				calls[key]++
			}
		}
		value, ok := values[key]
		return value, ok
	})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !loaded.OIDCCustodyConfigured() {
		t.Fatal("complete OIDC custody configuration = false")
	}
	for _, key := range oidcCustodyKeys {
		if calls[key] != 1 {
			t.Errorf("lookup calls for %s = %d, want exactly one snapshot lookup", key, calls[key])
		}
	}
}

func TestLoadNonProductionOIDCSeedRequiresOrdinaryCustody(t *testing.T) {
	t.Parallel()

	values := validConfiguration()
	for _, key := range oidcCustodyKeys {
		delete(values, key)
	}
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_ENABLED"] = "true"
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_ISSUER"] = "https://issuer.example.test/tenant"
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_CLIENT_ID"] = "client-id"
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_REDIRECT_URI"] = "https://control.example.test/api/v1/oidc/callback"
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_OWNER_SUBJECT"] = "named-subject"

	if _, err := config.Load(mapLookup(values)); err == nil || !strings.Contains(err.Error(), "OIDC") {
		t.Fatalf("Load() seed without ordinary OIDC custody error = %v", err)
	}
}

func maskName(mask int) string {
	return "mask-" + strconv.Itoa(mask)
}

func mustDecode(t *testing.T, encoded string) []byte {
	t.Helper()
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	return decoded
}
