package audit_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

func TestPackageCatalogueItemCreatedNamesATargetOrTheDefinitionsRoute(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		target, route string
		valid         bool
	}{
		"app item":                       {"com.example.tool", "", true},
		"definitions item":               {"", "definitions", true},
		"app item without a target":      {"", "", false},
		"definitions item with a target": {"com.example.tool", "definitions", false},
		"another route":                  {"", "patcher", false},
	} {
		_, err := audit.NewMDMPackageCatalogue(audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueItemCreated, Actor: uuid.New(), Session: uuid.New(), Item: uuid.New(),
			InstallerIdentifier: "com.example.tool.pkg", PublisherTeamID: "EXAMPLE001", TargetBundleIdentifier: test.target, DeliveryRoute: test.route, At: time.Now().UTC()})
		if (err == nil) != test.valid {
			t.Errorf("%s: err = %v, want valid %t", name, err, test.valid)
		}
	}
}
