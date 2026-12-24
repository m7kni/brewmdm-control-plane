package config_test

import (
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

func mdmConfiguration() map[string]string {
	values := validConfiguration()
	values["BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE"] = "secret://scep/example"
	values["BREWMDM_MDM_SCEP_CA_SECRET_VERSION"] = "1"
	values["BREWMDM_MDM_ASSET_ORIGIN"] = "https://assets.example.test"
	return values
}

// Every finished feature ships on (#1566): a retired switch or moved runtime
// value still set by an old renderer neither refuses startup nor changes what
// the server runs. It is only reported, so startup can warn.
func TestRetiredKeysAreReportedAndNeverRead(t *testing.T) {
	if len(config.RetiredKeys) == 0 || !slices.IsSorted(config.RetiredKeys) {
		t.Fatal("RetiredKeys must be a sorted, non-empty list")
	}
	baseline, err := config.Load(mapLookup(mdmConfiguration()))
	if err != nil || baseline.MDM == nil {
		t.Fatalf("baseline MDM configuration: %v", err)
	}
	if len(baseline.RetiredKeysSet) != 0 {
		t.Fatalf("no retired key set, but RetiredKeysSet = %v", baseline.RetiredKeysSet)
	}
	for _, key := range config.RetiredKeys {
		for _, value := range []string{"true", "false", "3600", "TRUE", ""} {
			for _, mdm := range []bool{true, false} {
				values := validConfiguration()
				if mdm {
					values = mdmConfiguration()
				}
				values[key] = value
				loaded, err := config.Load(mapLookup(values))
				if err != nil {
					t.Fatalf("%s=%q (MDM %t) refused startup: %v", key, value, mdm, err)
				}
				if !slices.Equal(loaded.RetiredKeysSet, []string{key}) {
					t.Fatalf("%s=%q reported %v", key, value, loaded.RetiredKeysSet)
				}
				if mdm && (loaded.MDM == nil || loaded.MDM.FileVaultEscrowEnabled != baseline.MDM.FileVaultEscrowEnabled || loaded.AppleBusinessCustodyDir != baseline.AppleBusinessCustodyDir) {
					t.Fatalf("%s=%q changed the MDM configuration: %+v", key, value, loaded.MDM)
				}
				if loaded.Advisory != baseline.Advisory {
					t.Fatalf("%s=%q changed the advisory configuration", key, value)
				}
			}
		}
	}
	values := mdmConfiguration()
	values["BREWMDM_MDM_REMOTE_OPERATIONS_ENABLED"] = "true"
	values["BREWMDM_ADVISORY_PROVIDER_ENABLED"] = "false"
	loaded, err := config.Load(mapLookup(values))
	if err != nil || !slices.Equal(loaded.RetiredKeysSet, []string{"BREWMDM_ADVISORY_PROVIDER_ENABLED", "BREWMDM_MDM_REMOTE_OPERATIONS_ENABLED"}) {
		t.Fatalf("two retired keys = %v, %v; want both, sorted", loaded.RetiredKeysSet, err)
	}
}

// A retired key is never a live setting: no Go source outside this package's
// retirement list may name one, so a handler cannot read it back.
func TestRetiredKeysAreNotInTheStartupRefusalVocabulary(t *testing.T) {
	for _, key := range config.RetiredKeys {
		values := mdmConfiguration()
		values[key] = "not a value any loader accepted"
		if _, err := config.Load(mapLookup(values)); err != nil {
			t.Fatalf("%s is still validated: %v", key, err)
		}
	}
}

// Advisory provider overrides no longer need an enable key, but remain
// confined to the test environment.
func TestAdvisoryOverridesNeedNoEnableKeyAndStayTestOnly(t *testing.T) {
	values := validConfiguration()
	loaded, err := config.Load(mapLookup(values))
	if err != nil || loaded.Advisory.OSVBaseURL != config.DefaultAdvisoryOSVBaseURL || loaded.Advisory.KEVBaseURL != config.DefaultAdvisoryKEVBaseURL {
		t.Fatalf("default advisory endpoints = %+v, %v", loaded.Advisory, err)
	}
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "test"
	values["BREWMDM_ADVISORY_OSV_BASE_URL"] = "https://osv.example.test"
	loaded, err = config.Load(mapLookup(values))
	if err != nil || loaded.Advisory.OSVBaseURL != "https://osv.example.test" {
		t.Fatalf("test override = %+v, %v", loaded.Advisory, err)
	}
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "production"
	if _, err := config.Load(mapLookup(values)); err == nil {
		t.Fatal("advisory override accepted outside the test environment")
	}
}
