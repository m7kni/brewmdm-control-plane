package advisory

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// newlyApprovedCatalogue holds one package approval reviewed against
// synthetic snapshots. It is not one of the pinned older decisions.
func newlyApprovedCatalogue(t *testing.T) Catalogue {
	t.Helper()
	const repository = "https://github.com/espeak-ng/espeak-ng"
	catalogue := testCatalogueForLoader()
	row := &catalogue.Rows[0]
	row.Formula.Token = "espeak-ng"
	row.Coordinate.Name = "espeak-ng"
	const archive = repository + "/archive/refs/tags/1.52.0.tar.gz"
	entry := CatalogueEvidence{SourceField: "osv.affected.ranges.repo", RawURL: repository, NormalizedRepository: repository, UpstreamRecord: "OSV-SYNTH-RANGE"}
	row.Evidence = []CatalogueEvidence{
		{SourceField: "homebrew.urls.stable.url", RawURL: archive},
		entry,
		affectedPackageEvidence(catalogue, *row, archive, entry),
	}
	if retainedFormulaApproval(catalogue, *row) {
		t.Fatal("fixture must be a new approval, not a pinned decision")
	}
	return catalogue
}

func TestNewApprovalFollowsUpgradesThroughAdvisoryRanges(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := startAdvisoryReadSchema(t)
	owner := seedAdvisoryReadSession(ctx, t, harness)
	device, _ := seedAdvisoryReadObservation(ctx, t, harness, owner.UserID, "range-fixture", "1.52.0")
	install := func(facts string) {
		t.Helper()
		// The fixture rewrites a package key, which the application role cannot update.
		if _, err := harness.MigrationPool().Exec(ctx, `UPDATE device_homebrew_inventory_current_packages
SET token = 'espeak-ng', facts = $2::jsonb WHERE device_id = $1`, device, facts); err != nil {
			t.Fatal(err)
		}
	}

	// OSV expands an OSS-Fuzz advisory's commit range to the releases inside it
	// and matches an installed version against that list. An unknown version
	// string gets the same empty answer as an unaffected release.
	affected := []string{"1.51", "1.52.0", "1.52.1"}
	var asked []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/vulns/OSV-SYNTH-RANGE" {
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "OSV-SYNTH-RANGE", "affected": []any{map[string]any{
				"package":            map[string]string{"ecosystem": "OSS-Fuzz", "name": "espeak-ng"},
				"ecosystem_specific": map[string]string{"severity": "HIGH"},
				"ranges":             []any{map[string]any{"type": "GIT", "events": []any{map[string]string{"introduced": "aaaa"}, map[string]string{"fixed": "bbbb"}}}},
				"versions":           affected,
			}}})
			return
		}
		var batch struct {
			Queries []struct {
				Package struct{ Ecosystem, Name string }
				Version string
			}
		}
		if r.URL.Path != "/v1/querybatch" || json.NewDecoder(r.Body).Decode(&batch) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		results := make([]json.RawMessage, 0, len(batch.Queries))
		for _, q := range batch.Queries {
			asked = append(asked, q.Version)
			if q.Package.Ecosystem == "OSS-Fuzz" && q.Package.Name == "espeak-ng" && slices.Contains(affected, q.Version) {
				results = append(results, json.RawMessage(`{"vulns":[{"id":"OSV-SYNTH-RANGE"}]}`))
			} else {
				results = append(results, json.RawMessage(`{}`))
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))
	t.Cleanup(server.Close)
	provider, err := NewOSVProvider(server.Client(), server.URL, 0)
	if err != nil {
		t.Fatal(err)
	}
	mapper, err := NewCatalogueMapper(newlyApprovedCatalogue(t))
	if err != nil {
		t.Fatal(err)
	}
	pool := harness.ApplicationPool()
	service := NewService(pool, mapper, provider)
	refresh := func() string {
		t.Helper()
		receipt, err := service.Refresh(ctx)
		if err != nil || receipt.ProviderState != ProviderAvailable {
			t.Fatalf("refresh = %#v, %v", receipt, err)
		}
		return receipt.ID
	}
	lastTransition := func() string {
		t.Helper()
		var kind string
		if err := pool.QueryRow(ctx, `SELECT transition_kind FROM advisory_finding_transitions WHERE device_id = $1 AND advisory_id = 'OSV-SYNTH-RANGE' ORDER BY transition_sequence DESC LIMIT 1`, device).Scan(&kind); err != nil {
			t.Fatal(err)
		}
		return kind
	}

	install(`{"installed":[{"version":"1.52.0"},{"version":"1.52.0_1"},{"version":"1.52.1"},{"version":"1.52.1_2"},{"version":"1.53.0"},{"version":"1.53.0_1"},{"version":"HEAD-1520aa"},{"version":"1.52.0w"}]}`)
	refreshID := refresh()
	for version, want := range map[string]string{
		"1.52.0":      "findings", // The release the approval was reviewed at.
		"1.52.0_1":    "findings",
		"1.52.1":      "findings", // Later releases, inside and outside the range.
		"1.52.1_2":    "findings",
		"1.53.0":      "zero-findings",
		"1.53.0_1":    "zero-findings",
		"HEAD-1520aa": "provider-unavailable", // Not ordered against releases.
		"1.52.0w":     "provider-unavailable",
	} {
		var state string
		if err := pool.QueryRow(ctx, `SELECT assessment_state FROM advisory_package_assessments WHERE refresh_id = $1 AND device_id = $2 AND token = 'espeak-ng' AND installed_version = $3`, refreshID, device, version).Scan(&state); err != nil || state != want {
			t.Errorf("installed %s: state = %q, %v; want %q", version, state, err, want)
		}
	}
	if slices.ContainsFunc(asked, func(version string) bool { return strings.ContainsAny(version, "_H") }) {
		t.Errorf("provider was asked about a Homebrew revision or HEAD build: %v", asked)
	}
	if got := lastTransition(); got != transitionDetected {
		t.Fatalf("transition = %q, want %q", got, transitionDetected)
	}

	// An unknown result is not evidence of a fix.
	install(`{"installed":[{"version":"HEAD-1520aa"}]}`)
	refresh()
	if got := lastTransition(); got != transitionDetected {
		t.Errorf("an incomparable version closed the finding: transition = %q", got)
	}
	install(`{"installed":[{"version":"1.53.0_1"}]}`)
	refresh()
	if got := lastTransition(); got != transitionResolved {
		t.Errorf("an unaffected upgrade left the finding open: transition = %q", got)
	}
}
