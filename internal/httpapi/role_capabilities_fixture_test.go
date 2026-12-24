package httpapi

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/repotest"
)

// The console role-matrix e2e specs mount sessions from
// web/e2e/fixtures/role-capabilities.json. It must be exactly the server's
// session projection for each preset, so a browser proof of what a role sees
// is a proof about the real projection (BMC-0355: device-secrets.reveal for
// Owner and Admin only).
func TestConsoleRoleCapabilityFixtureMatchesSessionProjection(t *testing.T) {
	t.Parallel()
	path := filepath.Join(repotest.Root(t), "web", "e2e", "fixtures", "role-capabilities.json")
	contents, err := os.ReadFile(path) // #nosec G304 -- fixed repository fixture checked by this test.
	if err != nil {
		t.Fatalf("read role capability fixture: %v", err)
	}
	var fixture map[string][]string
	if err := json.Unmarshal(contents, &fixture); err != nil {
		t.Fatalf("decode role capability fixture: %v", err)
	}
	want := map[string][]string{}
	for _, role := range []authz.Role{authz.Owner, authz.Admin, authz.Operator, authz.Auditor} {
		capabilities := []string{}
		for _, capability := range authz.Capabilities(role) {
			capabilities = append(capabilities, string(capability))
		}
		want[string(role)] = capabilities
	}
	if !reflect.DeepEqual(fixture, want) {
		t.Fatalf("web/e2e/fixtures/role-capabilities.json drifted from authz.Capabilities:\n got %v\nwant %v", fixture, want)
	}
}
