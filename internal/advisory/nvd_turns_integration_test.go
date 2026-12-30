package advisory

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// slowNVD answers a set number of requests in each refresh and leaves the next
// one waiting until the refresh runs out of time. Every version it answers for
// has one advisory.
type slowNVD struct {
	mu        sync.Mutex
	allowance int
	asked     []string
	// clean answers without an advisory, and down refuses every request.
	clean, down bool
}

// refill starts a refresh.
func (nvd *slowNVD) refill(allowance int) {
	nvd.mu.Lock()
	defer nvd.mu.Unlock()
	nvd.allowance, nvd.asked = allowance, nil
}

func (nvd *slowNVD) versions() []string {
	nvd.mu.Lock()
	defer nvd.mu.Unlock()
	return slices.Clone(nvd.asked)
}

func (nvd *slowNVD) RoundTrip(request *http.Request) (*http.Response, error) {
	version, _, _ := strings.Cut(strings.TrimPrefix(request.URL.Query().Get("cpeName"), "cpe:2.3:a:mozilla:firefox:"), ":")
	nvd.mu.Lock()
	nvd.asked = append(nvd.asked, version)
	nvd.allowance--
	wait, clean, down := nvd.allowance < 0, nvd.clean, nvd.down
	nvd.mu.Unlock()
	if wait {
		<-request.Context().Done()
		return nil, request.Context().Err()
	}
	return (&fakeUpstreams{answer: func(*http.Request) (int, any) {
		if down {
			return http.StatusServiceUnavailable, nil
		}
		if clean {
			return http.StatusOK, map[string]any{"resultsPerPage": 0, "startIndex": 0, "totalResults": 0, "vulnerabilities": []any{}}
		}
		return http.StatusOK, map[string]any{"resultsPerPage": 1, "startIndex": 0, "totalResults": 1, "vulnerabilities": []any{map[string]any{"cve": map[string]any{"id": "CVE-2026-1000"}}}}
	}}).RoundTrip(request)
}

// nvdFleet has one Mac for each of its Firefox versions. OSV is never asked: it
// is not asked about the HEAD build of curl that every Mac also has.
type nvdFleet struct {
	harness *testdb.Harness
	owner   auth.Session
	nvd     *slowNVD
	size    int
}

func newNVDFleet(ctx context.Context, t *testing.T, size int) *nvdFleet {
	t.Helper()
	fleet := &nvdFleet{harness: startAdvisoryReadSchema(t), nvd: &slowNVD{}, size: size}
	fleet.owner = seedAdvisoryReadSession(ctx, t, fleet.harness)
	for index := range size {
		version := fmt.Sprintf("130.%d", index)
		device, observation := seedAdvisoryReadObservation(ctx, t, fleet.harness, fleet.owner.UserID, "versions-"+version, "HEAD")
		if _, err := fleet.harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages (device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
 VALUES ($1,'cask','homebrew/cask','firefox',$2,clock_timestamp(),jsonb_build_object('installedVersion',$3::text))`, device, observation, version); err != nil {
			t.Fatal(err)
		}
	}
	return fleet
}

// refresh runs one refresh in which the NVD answers allowance requests. It uses
// the production composition, without the wait between requests and with a short
// limit. Every refresh is the first of a server that has just started, so what
// it knows comes from the database.
func (fleet *nvdFleet) refresh(ctx context.Context, t *testing.T, allowance int) (RefreshReceipt, []string) {
	t.Helper()
	runtime, err := NewRuntime(ctx, fleet.harness.ApplicationPool(), config.AdvisoryConfig{})
	if err != nil {
		t.Fatal(err)
	}
	sources := runtime.Service.provider.(*routedProvider).byEcosystem
	nvd := sources["CPE"].(*nvdProvider)
	nvd.client, nvd.minInterval = &http.Client{Transport: fleet.nvd}, 0
	sources[osvFormulaEcosystem].(*osvProvider).client = &http.Client{Transport: &fakeUpstreams{answer: func(*http.Request) (int, any) { return http.StatusTeapot, nil }}}
	runtime.Service.enricher = nil
	runtime.Service.refreshTimeout = 2 * time.Second
	fleet.nvd.refill(allowance)
	receipt, err := runtime.Service.Refresh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return receipt, fleet.nvd.versions()
}

// A fleet with more versions than one refresh can ask about still gets an
// answer for every one: each refresh keeps what it received and the next one
// carries on from there.
func TestRefreshesTakeTurnsThroughTheNVDVersions(t *testing.T) {
	ctx := t.Context()
	fleet := newNVDFleet(ctx, t, 7)
	turns := [][]string{}
	for turn, answered := range []int{3, 6, 7} {
		receipt, asked := fleet.refresh(ctx, t, 3)
		turns = append(turns, asked)
		if receipt.ProviderState != ProviderAvailable {
			t.Errorf("refresh %d recorded the sources as %s", turn+1, receipt.ProviderState)
		}
		assessed := fleet.assessments(ctx, t, receipt.ID)
		if assessed["findings"] != answered || assessed["provider-unavailable"] != fleet.size-answered || assessed["zero-findings"] != 0 {
			t.Errorf("refresh %d assessments = %v, want %d with findings and the others without an answer", turn+1, assessed, answered)
		}
	}
	for turn, asked := range turns {
		if len(asked) != 4 {
			t.Fatalf("refresh %d asked about %v, want four versions", turn+1, asked)
		}
	}
	first, second, third := turns[0], turns[1], turns[2]
	seen := map[string]bool{}
	for _, version := range slices.Concat(first[:3], second) {
		seen[version] = true
	}
	if len(seen) != fleet.size || second[0] != first[3] {
		t.Errorf("the second refresh asked about %v after %v, want the version that was cut off and then new ones", second, first)
	}
	// The last version comes first, then the ones answered longest ago.
	if want := []string{second[3], first[0], first[1], first[2]}; !slices.Equal(third, want) {
		t.Errorf("the third refresh asked about %v, want %v", third, want)
	}
}

func TestNVDRefreshWithMixedVersionAnswers(t *testing.T) {
	t.Parallel()
	const advisoryID = "CVE-2099-1000"
	ctx := t.Context()
	fleet := newNVDFleet(ctx, t, 2)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rest/json/cves/2.0" {
			switch r.URL.Query().Get("cpeName") {
			case "cpe:2.3:a:mozilla:firefox:130.0:*:*:*:*:*:*:*":
				w.WriteHeader(http.StatusNotFound)
				return
			case "cpe:2.3:a:mozilla:firefox:130.1:*:*:*:*:*:*:*":
				_, _ = fmt.Fprint(w, `{"resultsPerPage":1,"startIndex":0,"totalResults":1,"vulnerabilities":[{"cve":{"id":"`+advisoryID+`"}}]}`)
				return
			}
		}
		t.Errorf("unexpected upstream request: %s", r.URL)
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(upstream.Close)
	pool := fleet.harness.ApplicationPool()
	runtime, err := NewRuntime(ctx, pool, config.AdvisoryConfig{
		NVDBaseURL: upstream.URL, OSVBaseURL: upstream.URL, EPSSBaseURL: upstream.URL, KEVBaseURL: upstream.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	runtime.Service.provider.(*routedProvider).byEcosystem["CPE"].(*nvdProvider).minInterval = 0
	runtime.Service.enricher = nil
	receipt, err := runtime.Service.Refresh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.ProviderState != ProviderAvailable {
		t.Fatalf("mixed NVD refresh state = %s, want available", receipt.ProviderState)
	}

	overview, err := NewReadService(pool, 10).Overview(ctx, fleet.owner)
	if err != nil || len(overview.Findings) != 1 || overview.Findings[0].InstalledVersion != "130.1" || overview.Findings[0].AdvisoryID != advisoryID {
		t.Fatalf("overview findings = %+v, %v; want the finding for 130.1", overview.Findings, err)
	}
	var assessment string
	var incomplete bool
	if err := pool.QueryRow(ctx, `SELECT assessment_state,answer_incomplete FROM advisory_package_assessments
		WHERE refresh_id=$1 AND kind='cask' AND installed_version='130.0'`, receipt.ID).Scan(&assessment, &incomplete); err != nil {
		t.Fatal(err)
	}
	if assessment != "provider-unavailable" || !incomplete {
		t.Errorf("assessment for 130.0 = %s, incomplete=%t; want incomplete, not clean", assessment, incomplete)
	}
}

func (fleet *nvdFleet) assessments(ctx context.Context, t *testing.T, refreshID string) map[string]int {
	t.Helper()
	rows, err := fleet.harness.ApplicationPool().Query(ctx, `SELECT assessment_state,count(*) FROM advisory_package_assessments WHERE refresh_id=$1 AND kind='cask' GROUP BY 1`, refreshID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	states := map[string]int{}
	for rows.Next() {
		var state string
		var count int
		if err := rows.Scan(&state, &count); err != nil {
			t.Fatal(err)
		}
		states[state] = count
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return states
}

// nvdCounts is what the console shows about the versions the NVD owes.
func (fleet *nvdFleet) nvdCounts(ctx context.Context, t *testing.T) (waiting, stale uint64) {
	t.Helper()
	overview, err := NewReadService(fleet.harness.ApplicationPool(), 10).Overview(ctx, fleet.owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, provider := range overview.Providers {
		if provider.Provider == "nvd" {
			waiting, stale = provider.VersionsWaiting, provider.VersionsStale
		} else if provider.VersionsWaiting != 0 || provider.VersionsStale != 0 {
			t.Errorf("%s counts NVD versions: %+v", provider.Provider, provider)
		}
	}
	return waiting, stale
}

func TestVersionsWithoutACurrentNVDAnswerAreCountedAndAskedSoon(t *testing.T) {
	ctx := t.Context()
	fleet := newNVDFleet(ctx, t, 3)
	service := NewService(fleet.harness.ApplicationPool(), NewCuratedMapper(), NewDisabledProvider())
	for _, step := range []struct {
		name           string
		down           bool
		allowance      int
		waiting        uint64
		after, through time.Duration
	}{
		{name: "one version did not get its turn", allowance: 2, waiting: 1, after: 14 * time.Minute, through: advisoryRefreshSpacing},
		{name: "the NVD refuses", down: true, allowance: 9, waiting: 1, after: 29 * time.Minute, through: 2 * advisoryRefreshSpacing},
		{name: "every version has an answer", allowance: 9, waiting: 0, after: 23 * time.Hour, through: advisoryRefreshInterval},
	} {
		fleet.nvd.down = step.down
		fleet.refresh(ctx, t, step.allowance)
		if waiting, stale := fleet.nvdCounts(ctx, t); waiting != step.waiting || stale != 0 {
			t.Errorf("%s: waiting=%d stale=%d, want %d and 0", step.name, waiting, stale, step.waiting)
		}
		if due, err := service.untilRefreshDue(ctx); err != nil || due <= step.after || due > step.through {
			t.Errorf("%s: the next refresh is due in %v, %v; want after %v and by %v", step.name, due, err, step.after, step.through)
		}
	}
}

// A clean answer resolves a finding only for the version it is about. The other
// version's old answer still reports its finding and says that it is old.
func TestAnOldNVDAnswerNeitherClearsNorResolves(t *testing.T) {
	ctx := t.Context()
	fleet := newNVDFleet(ctx, t, 2)
	if receipt, _ := fleet.refresh(ctx, t, 9); fleet.assessments(ctx, t, receipt.ID)["findings"] != 2 {
		t.Fatal("the two versions did not start with a finding each")
	}
	if _, err := fleet.harness.ApplicationPool().Exec(ctx, `UPDATE advisory_source_answers SET asked_at=asked_at-interval '37 hours',answered_at=answered_at-interval '37 hours'`); err != nil {
		t.Fatal(err)
	}
	fleet.nvd.clean = true
	receipt, _ := fleet.refresh(ctx, t, 1)
	if got := fleet.assessments(ctx, t, receipt.ID); got["zero-findings"] != 1 || got["provider-unavailable"] != 1 {
		t.Errorf("assessments = %v, want one clean version and one without a current answer", got)
	}
	if waiting, stale := fleet.nvdCounts(ctx, t); waiting != 0 || stale != 1 {
		t.Errorf("waiting=%d stale=%d, want one old answer", waiting, stale)
	}
	var reported, resolved int
	if err := fleet.harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM advisory_findings WHERE refresh_id=$1),(SELECT count(*) FROM advisory_finding_transitions WHERE transition_kind='resolved')`, receipt.ID).Scan(&reported, &resolved); err != nil || reported != 1 || resolved != 1 {
		t.Errorf("reported=%d resolved=%d err=%v, want the old finding reported and only the clean version's resolved", reported, resolved, err)
	}
}
