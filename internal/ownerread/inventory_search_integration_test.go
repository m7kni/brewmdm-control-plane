package ownerread

import (
	"context"
	"slices"
	"testing"
	"time"
)

// The console renders a package as its identity, "<tap>/<token>" (the token alone when
// the tap is empty), and offers that text as the thing to search for. A device's
// current-inventory search must find a package by the identity exactly as rendered.
func TestInventoryQuerySearchMatchesTheRenderedPackageIdentity(t *testing.T) {
	t.Parallel()
	harness := startOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 50)
	deviceID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Search Mac", "lab", time.Date(2026, time.January, 1, 1, 0, 0, 0, time.UTC))
	seedOwnerReadInventory(ctx, t, harness, deviceID)
	var observationID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT observation_id FROM device_homebrew_inventory_heads WHERE device_id = $1`, deviceID).Scan(&observationID); err != nil {
		t.Fatal(err)
	}
	const formulaFacts = `{"installed":[{"version":"1"}],"currentVersion":null,"outdated":false}`
	const caskFacts = `{"installedVersion":"3","currentVersion":null,"outdated":false}`
	for _, row := range []struct{ kind, tap, token, facts string }{
		{"formula", "homebrew/core", "hello", formulaFacts},
		{"formula", "acme/tools", "hello", formulaFacts},
		{"formula", "homebrew/core", "lib_x", formulaFacts},
		{"formula", "homebrew/core", "libyx", formulaFacts},
		{"formula", "homebrew/core", "pct%x", formulaFacts},
		{"formula", "homebrew/core", "pctyx", formulaFacts},
		{"formula", "homebrew/core", `back\slash`, formulaFacts},
		{"formula", "homebrew/core", "backslash", formulaFacts},
		{"cask", "homebrew/cask", "kitty@nightly", caskFacts},
	} {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages (device_id, kind, tap_key, token, observation_id, first_observed_at, facts) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)`,
			deviceID, row.kind, row.tap, row.token, observationID, time.Date(2026, time.January, 4, 1, 0, 0, 0, time.UTC), row.facts); err != nil {
			t.Fatalf("seed package %s/%s: %v", row.tap, row.token, err)
		}
	}

	for _, test := range []struct {
		name, search string
		want         []string
	}{
		{"rendered identity", "homebrew/core/hello", []string{"homebrew/core/hello"}},
		{"rendered identity folds case", "HOMEBREW/CORE/HELLO", []string{"homebrew/core/hello"}},
		{"rendered cask identity", "homebrew/cask/kitty@nightly", []string{"homebrew/cask/kitty@nightly"}},
		{"fragment spanning tap and token", "core/hel", []string{"homebrew/core/hello"}},
		{"token only", "hello", []string{"acme/tools/hello", "homebrew/core/hello"}},
		{"tap only", "acme/tools", []string{"acme/tools/hello"}},
		{"empty tap renders as the bare token", "git", []string{"git"}},
		{"underscore is literal", "lib_x", []string{"homebrew/core/lib_x"}},
		{"percent is literal", "pct%x", []string{"homebrew/core/pct%x"}},
		{"underscore is literal in the identity", "homebrew/core/lib_x", []string{"homebrew/core/lib_x"}},
		{"backslash is literal", `back\slash`, []string{`homebrew/core/back\slash`}},
		{"no match", "no-such-package", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			page, err := service.InventoryQuery(ctx, owner, deviceID, DepthQuery{Search: test.search, Sort: "identity", Direction: "asc", Filters: map[string]string{}})
			if err != nil {
				t.Fatalf("InventoryQuery(%q) error = %v", test.search, err)
			}
			var got []string
			for _, item := range page.Items {
				identity := item.Token
				if item.Tap != nil && *item.Tap != "" {
					identity = *item.Tap + "/" + item.Token
				}
				got = append(got, identity)
			}
			slices.Sort(got)
			if !slices.Equal(got, test.want) {
				t.Errorf("InventoryQuery(search %q) identities = %q, want %q", test.search, got, test.want)
			}
		})
	}
}
