package advisory

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// memoryAnswers keeps answers like the database does, on the test's clock.
type memoryAnswers map[PackageIdentity]sourceAnswer

func (memory memoryAnswers) current(context.Context, []MappedPackage) (map[PackageIdentity]sourceAnswer, error) {
	return maps.Clone(memory), nil
}

func (memory memoryAnswers) answered(_ context.Context, identity PackageIdentity, answer sourceAnswer) error {
	memory[identity] = answer
	return nil
}

func (memory memoryAnswers) asked(_ context.Context, identity PackageIdentity, at time.Time) error {
	answer := memory[identity]
	answer.askedAt = at
	memory[identity] = answer
	return nil
}

func firefoxVersions(count int) []MappedPackage {
	mapper := NewCuratedMapper()
	packages := make([]MappedPackage, 0, count)
	for index := range count {
		mapping := mapper.Map(HomebrewPackage{Kind: "cask", Tap: "homebrew/cask", Token: "firefox", Version: fmt.Sprintf("130.%d", index)})
		packages = append(packages, MappedPackage{Identity: mapping.Identity, Mapping: mapping})
	}
	return packages
}

func nvdOnFakeNetwork(t *testing.T, upstreams *fakeUpstreams) Provider {
	t.Helper()
	provider, err := NewNVDProvider(&http.Client{Transport: upstreams}, "https://nvd.example.test", nvdMinimumInterval)
	if err != nil {
		t.Fatal(err)
	}
	provider.(*nvdProvider).answers = memoryAnswers{}
	return provider
}

func queryWithin(t *testing.T, provider Provider, packages []MappedPackage) ProviderResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), advisoryRefreshTimeout)
	defer cancel()
	result, err := provider.Query(ctx, packages)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func oneNVDAdvisory(*http.Request) (int, any) {
	return http.StatusOK, map[string]any{"resultsPerPage": 1, "startIndex": 0, "totalResults": 1, "vulnerabilities": []any{map[string]any{"cve": map[string]any{"id": "CVE-2026-1000"}}}}
}

// The stated bound: 200 versions have an answer after twelve refreshes, when the
// NVD takes half a second for each.
func TestTwoHundredVersionsHaveAnNVDAnswerWithinTwelveRefreshes(t *testing.T) {
	const fleet, bound = 200, 12
	synctest.Test(t, func(t *testing.T) {
		upstreams := &fakeUpstreams{latency: map[string]time.Duration{"nvd.example.test": 500 * time.Millisecond}, answer: oneNVDAdvisory}
		provider, packages := nvdOnFakeNetwork(t, upstreams), firefoxVersions(fleet)
		refreshes, missing := 0, fleet
		for missing > 0 && refreshes < 2*bound {
			start := time.Now()
			result := queryWithin(t, provider, packages)
			refreshes++
			if result.State != ProviderAvailable || len(result.Findings) != fleet-len(result.Incomplete) || len(result.Incomplete) >= missing {
				t.Fatalf("refresh %d: state=%s findings=%d without an answer=%d, before it %d", refreshes, result.State, len(result.Findings), len(result.Incomplete), missing)
			}
			if elapsed := time.Since(start); elapsed > advisoryRefreshTimeout {
				t.Errorf("refresh %d took %v", refreshes, elapsed)
			}
			missing = len(result.Incomplete)
			time.Sleep(advisoryRefreshSpacing)
		}
		t.Logf("%d versions have an answer after %d refreshes", fleet, refreshes)
		if refreshes > bound {
			t.Errorf("%d versions took %d refreshes, want at most %d", fleet, refreshes, bound)
		}
		starts := upstreams.starts["nvd.example.test"]
		for index := 1; index < len(starts); index++ {
			if gap := starts[index].Sub(starts[index-1]); gap < 6*time.Second {
				t.Errorf("request %d started %v after the one before it, want at least 6s", index, gap)
			}
			// The public limit without a key is 5 requests in any 30 seconds.
			if index >= 5 && starts[index].Sub(starts[index-5]) < 30*time.Second {
				t.Errorf("requests %d to %d started within 30 seconds", index-5, index)
			}
		}
	})
}

func TestAnNVDAnswerPastItsAgeIsIncompleteButStillEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		latency := map[string]time.Duration{}
		provider, packages := nvdOnFakeNetwork(t, &fakeUpstreams{latency: latency, answer: oneNVDAdvisory}), firefoxVersions(2)
		queryWithin(t, provider, packages)
		// From here each answer takes most of a refresh, so only one version gets a turn.
		latency["nvd.example.test"] = 100 * time.Second
		time.Sleep(ProviderStaleAfter - 5*time.Minute)
		if result := queryWithin(t, provider, packages); len(result.Incomplete) != 0 || len(result.Findings) != 2 {
			t.Errorf("before the age limit: %d incomplete, %d findings", len(result.Incomplete), len(result.Findings))
		}
		time.Sleep(ProviderStaleAfter - time.Minute)
		// Now the other version is asked, and the one answered before is too old.
		result := queryWithin(t, provider, packages)
		_, old := result.Incomplete[packages[0].Identity]
		if !old || len(result.Incomplete) != 1 || len(result.Findings) != 2 || result.State != ProviderAvailable {
			t.Errorf("past the age limit: %+v, want the first version incomplete with its finding", result)
		}
	})
}

// One version that the NVD always refuses costs a refresh its turn, not the
// other versions theirs.
func TestARefusedNVDVersionGoesToTheBackOfTheQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		packages := firefoxVersions(3)
		provider := nvdOnFakeNetwork(t, &fakeUpstreams{answer: func(request *http.Request) (int, any) {
			if strings.Contains(request.URL.Query().Get("cpeName"), ":"+packages[0].Identity.Version+":") {
				return http.StatusInternalServerError, nil
			}
			return oneNVDAdvisory(request)
		}})
		for range 2 {
			if result := queryWithin(t, provider, packages); result.State != ProviderUnavailable {
				t.Errorf("a refused request was recorded as %s", result.State)
			}
			time.Sleep(advisoryRefreshSpacing)
		}
		known := provider.(*nvdProvider).answers.(memoryAnswers)
		answered := slices.DeleteFunc(slices.Clone(packages), func(pkg MappedPackage) bool { return known[pkg.Identity].answeredAt.IsZero() })
		if len(answered) != 2 || answered[0].Identity != packages[1].Identity {
			t.Errorf("answered = %v, want the two versions after the refused one", answered)
		}
	})
}
