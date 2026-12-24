package config_test

import (
	"path/filepath"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

func TestAppleBusinessCustodyIsADirectoryPrerequisiteOnly(t *testing.T) {
	const key = "BREWMDM_APPLE_BUSINESS_CUSTODY_DIR"
	values := validConfiguration()
	loaded, err := config.Load(mapLookup(values))
	if err != nil || loaded.AppleBusinessCustodyDir != "" {
		t.Fatalf("absent custody directory: %v", err)
	}
	for _, invalid := range []string{"", "/", "relative", "/path/../alias"} {
		values[key] = invalid
		if _, err := config.Load(mapLookup(values)); err == nil {
			t.Errorf("accepted invalid custody directory %q", invalid)
		}
	}
	dir := filepath.Join(t.TempDir(), "custody")
	values[key] = dir
	loaded, err = config.Load(mapLookup(values))
	if err != nil || loaded.AppleBusinessCustodyDir != dir || loaded.MDM != nil {
		t.Fatalf("deployment custody directory should not enable MDM: %v", err)
	}
}
