package config_test

import (
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

func TestLoadMDMHostPrerequisitesIndependentlyOfPushSetup(t *testing.T) {
	t.Parallel()
	values := validConfiguration()
	values["BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE"] = "/run/example/scep-issuer.json"
	// SSO and Settings can start even though this host is not ready for devices.
	loaded, err := config.Load(mapLookup(values))
	if err != nil || loaded.MDM == nil || loaded.MDM.SCEPCASecretReference == "" || loaded.MDM.SCEPCASecretVersion != "" || loaded.MDM.AssetOrigin != "" {
		t.Fatalf("partial host configuration: %v", err)
	}
	values["BREWMDM_MDM_SCEP_CA_SECRET_VERSION"] = "1"
	values["BREWMDM_MDM_ASSET_ORIGIN"] = "https://assets.example.test"
	loaded, err = config.Load(mapLookup(values))
	if err != nil || loaded.MDM == nil || loaded.MDM.SCEPCASecretVersion != "1" || loaded.MDM.AssetOrigin != values["BREWMDM_MDM_ASSET_ORIGIN"] {
		t.Fatalf("host configuration with no push inputs: %v", err)
	}
}

func TestMDMLegacyADEProfileKeyIsIgnoredNotRefused(t *testing.T) {
	values := mdmConfiguration()
	loaded, err := config.Load(mapLookup(values))
	if err != nil || loaded.MDM == nil || loaded.MDM.LegacyADEProfileUUIDSet {
		t.Fatalf("absent legacy key reported present: %v", err)
	}
	const key = "BREWMDM_MDM_ADE_PROFILE_UUID"
	for _, value := range []string{"EE31F97D-Operator-Profile", "", " padded", "a b", "é", strings.Repeat("a", 256)} {
		values[key] = value
		loaded, err = config.Load(mapLookup(values))
		if err != nil || loaded.MDM == nil || !loaded.MDM.LegacyADEProfileUUIDSet {
			t.Fatalf("legacy key %q refused or unflagged: %v", value, err)
		}
	}
}
