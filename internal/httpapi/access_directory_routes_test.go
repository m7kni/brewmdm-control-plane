package httpapi

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/accessread"
)

// Use the daemon's directory reader without relying on the OIDC route filter.
// Even a router that still has the old write services must not infer read access.
func TestDirectoryReaderMountsNoLocalSignInReads(t *testing.T) {
	t.Parallel()
	config := fullManifestRouterConfig(t)
	config.WaveFiveReads.Access = accessread.NewService(nil, 10)
	router := composeFullManifestRouter(t, config)
	mounted := walkedRoutes(t, router)
	document := servedOpenAPI(t, router)
	paths := document["paths"].(map[string]any)
	for _, path := range []string{"/api/v1/access/invitations", "/api/v1/authentication/recovery/address"} {
		item, _ := paths[path].(map[string]any)
		if mounted["GET "+path] || item["get"] != nil {
			t.Errorf("directory reader exposes GET %s", path)
		}
	}
	for _, path := range []string{"/api/v1/access/users", "/api/v1/access/roles"} {
		item, _ := paths[path].(map[string]any)
		if !mounted["GET "+path] || item["get"] == nil {
			t.Errorf("directory reader lost GET %s", path)
		}
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	for _, name := range []string{"AccessInvitationV1", "AccessInvitationPageV1", "RecoveryAddressStatusV1"} {
		if schemas[name] != nil {
			t.Errorf("directory reader advertises %s", name)
		}
	}
}
