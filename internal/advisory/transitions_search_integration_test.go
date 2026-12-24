package advisory

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The console renders a package as its identity, "<tap>/<token>" (the token alone when
// the tap is empty), and offers that text as the thing to search for. The finding
// transition search must find a package by the identity exactly as rendered.
func TestFindingTransitionsSearchMatchesTheRenderedPackageIdentity(t *testing.T) {
	t.Parallel()
	harness := startAdvisoryReadSchema(t)
	ctx := context.Background()
	owner := seedAdvisoryReadSession(ctx, t, harness)
	deviceID, _ := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "transition-search-device", "8.10.1")
	refreshID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_refreshes (id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES ($1,'osv','available',clock_timestamp(),clock_timestamp(),clock_timestamp())`, refreshID); err != nil {
		t.Fatalf("seed refresh: %v", err)
	}
	occurredAt := time.Now().UTC()
	for _, row := range []struct{ kind, tap, token string }{
		{"formula", "homebrew/core", "hello"},
		{"formula", "acme/tools", "hello"},
		{"formula", "homebrew/core", "lib_x"},
		{"formula", "homebrew/core", "libyx"},
		{"formula", "homebrew/core", "pct%x"},
		{"formula", "homebrew/core", "pctyx"},
		{"formula", "homebrew/core", `back\slash`},
		{"formula", "homebrew/core", "backslash"},
		{"formula", "", "local-only"},
		{"cask", "homebrew/cask", "kitty@nightly"},
	} {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO advisory_finding_transitions (refresh_id,device_id,kind,tap_key,token,advisory_id,transition_kind,installed_versions,occurred_at,first_detection_known) VALUES ($1,$2,$3,$4,$5,'OSV-A','detected','["1"]'::jsonb,$6,true)`,
			refreshID, deviceID, row.kind, row.tap, row.token, occurredAt); err != nil {
			t.Fatalf("seed transition %s/%s: %v", row.tap, row.token, err)
		}
	}
	service := NewReadService(harness.ApplicationPool(), 50)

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
		{"empty tap renders as the bare token", "local-only", []string{"local-only"}},
		{"underscore is literal", "lib_x", []string{"homebrew/core/lib_x"}},
		{"percent is literal", "pct%x", []string{"homebrew/core/pct%x"}},
		{"underscore is literal in the identity", "homebrew/core/lib_x", []string{"homebrew/core/lib_x"}},
		{"backslash is literal", `back\slash`, []string{`homebrew/core/back\slash`}},
		{"no match", "no-such-package", nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			page, err := service.FindingTransitions(ctx, owner, FindingTransitionQuery{Search: test.search, State: transitionDetected})
			if err != nil {
				t.Fatalf("FindingTransitions(%q) error = %v", test.search, err)
			}
			var got []string
			for _, item := range page.Items {
				got = append(got, item.Identity)
			}
			slices.Sort(got)
			if !slices.Equal(got, test.want) {
				t.Errorf("FindingTransitions(search %q) identities = %q, want %q", test.search, got, test.want)
			}
		})
	}
}
