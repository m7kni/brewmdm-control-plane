package config_test

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

// Escrow ships with MDM in every environment. Neither value of the retired
// setting controls its state.
func TestFileVaultEscrowShipsWithMDMInEveryEnvironment(t *testing.T) {
	for _, environment := range []string{"production", "test"} {
		for _, retired := range []string{"", "true", "false"} {
			values := mdmConfiguration()
			values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = environment
			if retired != "" {
				values["BREWMDM_MDM_FILEVAULT_ESCROW_ENABLED"] = retired
			}
			loaded, err := config.Load(mapLookup(values))
			if err != nil {
				t.Fatalf("%s with retired key %q: %v", environment, retired, err)
			}
			if loaded.MDM == nil || !loaded.MDM.FileVaultEscrowEnabled {
				t.Fatalf("%s with retired key %q: expected FileVault escrow to ship with MDM", environment, retired)
			}
		}
	}
}
