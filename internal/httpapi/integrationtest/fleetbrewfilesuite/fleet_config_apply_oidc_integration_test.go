package fleetbrewfilesuite

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

// An apply token runs every published operation on its issuing Owner's provider
// identity alone (#1668), whichever way the router is composed: a stored local
// credential neither admits nor refuses a code apply. A Brewfile apply also
// publishes signed policy, through its own check.
func TestFleetConfigApplyHTTPUnderOIDCSessionAuthority(t *testing.T) {
	t.Parallel()
	resources := map[string]applyResource{
		"StaticGroup": {"StaticGroup", "engineering", staticSpec("Engineering")},
		"Brewfile":    {"Brewfile", "tools", map[string]any{"name": "Tools", "entries": []any{map[string]any{"kind": "brew", "value": "git"}}, "authoritative": false}},
	}
	for _, test := range []struct {
		name     string
		identity bool
		oidc     bool
		status   int
	}{
		{"active identity, default composition", true, false, 200},
		{"active identity, OIDC composition", true, true, 200},
		{"ended identity, default composition", false, false, 403},
		{"ended identity, OIDC composition", false, true, 403},
	} {
		for kind, resource := range resources {
			t.Run(test.name+", "+kind, func(t *testing.T) {
				f := newFleetApplyFixture(t)
				exec := func(sql string, args ...any) {
					t.Helper()
					if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
						t.Fatal(err)
					}
				}
				f.endpoint()
				bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, resource)
				body := applyBody(bundle, f.planOf(bundle))
				if !test.identity {
					exec(`UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE user_id = $1`, f.owner.UserID)
				}
				f.router = f.compose(test.oidc)
				response := f.post("apply", f.apply.Secret, "oidc-apply-key-0001", body, nil)
				if response.Code != test.status {
					t.Fatalf("apply = %d %s, want %d", response.Code, response.Body.String(), test.status)
				}
				published := int64(0)
				if test.status == 200 && kind == "Brewfile" {
					published = 1
				}
				f.requireSignedRevisions(published, published)
			})
		}
	}
}
