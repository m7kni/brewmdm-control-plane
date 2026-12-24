package fleetbrewfilesuite

import (
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
)

// A grant for the device list carries fleet.read alone. Its issuing Owner's
// current capabilities decide the filters that answer more than fleet.read, so
// an agent keeps the vulnerability drill-through; a grant for another operation
// does not reach the list at all.
func TestAgentGrantDeviceFiltersFollowTheIssuer(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) { kit.withGroups(config) })
	service := ownerread.NewService(kit.pool, 10, 1<<20)
	ctx, session := kit.admit("GET /api/v1/devices", authz.FleetRead)
	otherCtx, other := kit.admit("GET /api/v1/vulnerabilities/packages", authz.VulnerabilitiesRead)
	for name, filters := range map[string]map[string]string{
		"release mismatch": {"agentReleaseMismatch": "true"},
		"vulnerability":    {"vulnerabilityKind": "formula", "vulnerabilityIdentity": "homebrew/core/zsh"},
	} {
		if _, err := service.ListDevicesQuery(ctx, session, ownerread.ListQuery{Filters: filters}); err != nil {
			t.Errorf("%s filter for the Owner's grant = %v", name, err)
		}
		if _, err := service.ListDevicesQuery(otherCtx, other, ownerread.ListQuery{Filters: filters}); !errors.Is(err, ownerread.ErrForbidden) {
			t.Errorf("%s filter for another operation's grant = %v, want forbidden", name, err)
		}
	}
}
