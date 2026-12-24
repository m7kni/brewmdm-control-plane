package advisory

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// fakeUpstreams answers provider requests in memory, each after its host's
// latency on the test's clock, and records when each host was asked.
type fakeUpstreams struct {
	latency map[string]time.Duration
	answer  func(*http.Request) (int, any)

	mu     sync.Mutex
	starts map[string][]time.Time
}

func (upstreams *fakeUpstreams) RoundTrip(request *http.Request) (*http.Response, error) {
	host := request.URL.Host
	upstreams.mu.Lock()
	if upstreams.starts == nil {
		upstreams.starts = map[string][]time.Time{}
	}
	upstreams.starts[host] = append(upstreams.starts[host], time.Now())
	upstreams.mu.Unlock()
	if request.Body != nil {
		_ = request.Body.Close()
	}
	select {
	case <-request.Context().Done():
		return nil, request.Context().Err()
	case <-time.After(upstreams.latency[host]):
	}
	status, body := upstreams.answer(request)
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(raw))), Request: request}, nil
}

// Fifteen cask versions and sixty formula advisories take each source about 90
// seconds at its own pace. One after the other they cannot fit in a refresh.
func TestIndependentSourcesShareOneRefreshBudgetAtTheirOwnPace(t *testing.T) {
	const (
		casks, advisories = 15, 60
		latency           = 500 * time.Millisecond
		nvdHost, osvHost  = "nvd.example.test", "osv.example.test"
	)
	mapper := NewCuratedMapper()
	formula := mapper.Map(HomebrewPackage{Kind: "formula", Tap: "homebrew/core", Token: "curl", Version: "8.10.1"})
	packages := []MappedPackage{{Identity: formula.Identity, Mapping: formula}}
	want := []string{}
	for version := range casks {
		cask := mapper.Map(HomebrewPackage{Kind: "cask", Tap: "homebrew/cask", Token: "firefox", Version: fmt.Sprintf("130.%d", version)})
		packages = append(packages, MappedPackage{Identity: cask.Identity, Mapping: cask})
		want = append(want, "CVE-2026-1000")
	}
	vulnerabilities := []map[string]any{}
	for i := range advisories {
		id := fmt.Sprintf("CVE-2026-2%03d", i)
		vulnerabilities = append(vulnerabilities, map[string]any{"id": id})
		want = append(want, id)
	}
	synctest.Test(t, func(t *testing.T) {
		upstreams := &fakeUpstreams{
			latency: map[string]time.Duration{nvdHost: latency, osvHost: latency},
			answer: func(request *http.Request) (int, any) {
				switch {
				case request.URL.Host == nvdHost:
					return http.StatusOK, map[string]any{"resultsPerPage": 1, "startIndex": 0, "totalResults": 1, "vulnerabilities": []any{map[string]any{"cve": map[string]any{"id": "CVE-2026-1000"}}}}
				case request.URL.Path == "/v1/querybatch":
					return http.StatusOK, map[string]any{"results": []any{map[string]any{"vulns": vulnerabilities}}}
				default:
					id := strings.TrimPrefix(request.URL.Path, "/v1/vulns/")
					return http.StatusOK, map[string]any{"id": id, "affected": []any{map[string]any{"package": map[string]any{"ecosystem": formula.Identity.Ecosystem, "name": formula.Identity.Name}}}}
				}
			},
		}
		client := &http.Client{Transport: upstreams}
		nvd, err := NewNVDProvider(client, "https://"+nvdHost, nvdMinimumInterval)
		if err != nil {
			t.Fatal(err)
		}
		osv, err := NewOSVProvider(client, "https://"+osvHost, osvMinimumInterval)
		if err != nil {
			t.Fatal(err)
		}
		provider, err := NewRoutedProvider(map[string]Provider{osvFormulaEcosystem: osv, "CPE": nvd})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), advisoryRefreshTimeout)
		defer cancel()
		start := time.Now()
		result, err := provider.Query(ctx, packages)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("sources: %v for %d NVD and %d OSV requests", time.Since(start), len(upstreams.starts[nvdHost]), len(upstreams.starts[osvHost]))
		if result.State != ProviderAvailable {
			t.Fatalf("the refresh budget ran out: states = %v after %v", result.ProviderStates, time.Since(start))
		}
		got := []string{}
		for _, finding := range result.Findings {
			got = append(got, finding.AdvisoryID)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("merged findings = %v, want %v", got, want)
		}
		for host, interval := range map[string]time.Duration{nvdHost: nvdMinimumInterval, osvHost: osvMinimumInterval} {
			starts := upstreams.starts[host]
			for i := 1; i < len(starts); i++ {
				if gap := starts[i].Sub(starts[i-1].Add(latency)); gap < interval {
					t.Errorf("%s request %d followed the last answer after %v, want at least %v", host, i, gap, interval)
				}
			}
		}
		if len(upstreams.starts[nvdHost]) != casks || len(upstreams.starts[osvHost]) != advisories+1 {
			t.Errorf("requests: nvd=%d osv=%d", len(upstreams.starts[nvdHost]), len(upstreams.starts[osvHost]))
		}
	})
}

const (
	epssHost = "epss.example.test"
	kevHost  = "kev.example.test"
)

// exploitationAnswer lists CVE-2026-0001 as scored and exploited. A host in
// failing answers 503.
func exploitationAnswer(failing map[string]bool) func(*http.Request) (int, any) {
	return func(request *http.Request) (int, any) {
		switch {
		case failing[request.URL.Host]:
			return http.StatusServiceUnavailable, nil
		case request.URL.Host == epssHost:
			return http.StatusOK, map[string]any{"data": []any{map[string]any{"cve": "CVE-2026-0001", "epss": "0.42", "percentile": "0.88", "date": "2026-08-24"}}}
		default:
			return http.StatusOK, map[string]any{"vulnerabilities": []any{map[string]any{"cveID": "CVE-2026-0001", "dateAdded": "2026-08-25"}}}
		}
	}
}

func fakeEnricher(t *testing.T, upstreams *fakeUpstreams) ExploitationEnricher {
	t.Helper()
	enricher, err := NewPublicExploitationEnricher(&http.Client{Transport: upstreams}, "https://"+epssHost+"/epss", "https://"+kevHost+"/kev")
	if err != nil {
		t.Fatal(err)
	}
	return enricher
}

func TestExploitationSourcesAreReadSideBySide(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		enricher := fakeEnricher(t, &fakeUpstreams{latency: map[string]time.Duration{epssHost: 20 * time.Second, kevHost: 25 * time.Second}, answer: exploitationAnswer(nil)})
		start := time.Now()
		signals, err := enricher.Enrich(t.Context(), []string{"CVE-2026-0001", "CVE-2026-0002"})
		if err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed != 25*time.Second {
			t.Errorf("enrichment took %v, want the slower source's 25s", elapsed)
		}
		listed, unlisted := signals["CVE-2026-0001"], signals["CVE-2026-0002"]
		if listed.EPSSScore == nil || *listed.EPSSScore != 0.42 || listed.KnownExploited == nil || !*listed.KnownExploited || listed.AsOf == nil || listed.AsOf.Format(time.DateOnly) != "2026-08-25" {
			t.Errorf("listed signal = %#v", listed)
		}
		if unlisted.EPSSScore != nil || unlisted.KnownExploited == nil || *unlisted.KnownExploited || unlisted.AsOf != nil {
			t.Errorf("unlisted signal = %#v", unlisted)
		}
	})
}

// What one exploitation source answered stands when the other one fails. The
// failed source leaves its part unknown.
func TestOneExploitationSourceFailingLeavesTheOther(t *testing.T) {
	for name, test := range map[string]struct {
		failing         string
		scored, checked bool
	}{
		"epss": {failing: epssHost, checked: true},
		"kev":  {failing: kevHost, scored: true},
	} {
		t.Run(name, func(t *testing.T) {
			enricher := fakeEnricher(t, &fakeUpstreams{answer: exploitationAnswer(map[string]bool{test.failing: true})})
			signals, err := enricher.Enrich(t.Context(), []string{"CVE-2026-0001"})
			if err == nil {
				t.Error("a failed source was not reported")
			}
			signal := signals["CVE-2026-0001"]
			if (signal.EPSSScore != nil) != test.scored || (signal.KnownExploited != nil) != test.checked {
				t.Errorf("signal = %#v, want scored=%t checked=%t", signal, test.scored, test.checked)
			}
		})
	}
}

type enricherFunc func(context.Context, []string) (map[string]ExploitationSignal, error)

func (enrich enricherFunc) Enrich(ctx context.Context, ids []string) (map[string]ExploitationSignal, error) {
	return enrich(ctx, ids)
}

// A source that never answers costs the refresh its own budget and no finding.
func TestEnrichmentIsBoundedAndCannotRemoveAFinding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		exploited := true
		service := &Service{enricher: enricherFunc(func(ctx context.Context, ids []string) (map[string]ExploitationSignal, error) {
			<-ctx.Done()
			return map[string]ExploitationSignal{ids[0]: {KnownExploited: &exploited}}, ctx.Err()
		})}
		result := ProviderResult{Provider: "multi", State: ProviderAvailable, ProviderStates: map[string]ProviderState{"osv": ProviderAvailable}, Findings: []Finding{{AdvisoryID: "CVE-2026-0001"}}}
		start := time.Now()
		service.enrich(t.Context(), &result)
		if elapsed := time.Since(start); elapsed != advisoryEnrichmentTimeout {
			t.Errorf("enrichment took %v, want %v", elapsed, advisoryEnrichmentTimeout)
		}
		if result.State != ProviderAvailable || len(result.Findings) != 1 || result.Findings[0].KnownExploited != nil {
			t.Errorf("result = %#v, want the finding with an unknown signal", result)
		}
		want := map[string]ProviderState{"osv": ProviderAvailable, "epss": ProviderUnavailable, "kev": ProviderUnavailable}
		if !reflect.DeepEqual(result.ProviderStates, want) {
			t.Errorf("states = %v, want %v", result.ProviderStates, want)
		}
	})
}

func TestOSVRefreshMakesProgressOnlyWithMatchingModifiedDates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const host = "osv.example.test"
		formula := NewCuratedMapper().Map(HomebrewPackage{Kind: "formula", Tap: "homebrew/core", Token: "curl", Version: "8.10.1"})
		packages := []MappedPackage{{Identity: formula.Identity, Mapping: formula}}
		changed := ""
		upstream := &fakeUpstreams{latency: map[string]time.Duration{host: 500 * time.Millisecond}, answer: func(r *http.Request) (int, any) {
			modified := func(id string) string {
				if id == changed {
					return "2026-09-02T00:00:00Z"
				}
				return "2026-09-01T00:00:00Z"
			}
			if r.URL.Path == "/v1/querybatch" {
				var matches []map[string]string
				for i := range 100 {
					id := fmt.Sprintf("CVE-2026-2%03d", i)
					matches = append(matches, map[string]string{"id": id, "modified": modified(id)})
				}
				return 200, map[string]any{"results": []any{map[string]any{"vulns": matches}}}
			}
			id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
			return 200, map[string]any{"id": id, "modified": modified(id), "affected": []any{map[string]any{"package": map[string]any{"ecosystem": formula.Identity.Ecosystem, "name": formula.Identity.Name}}}}
		}}
		p, err := NewOSVProvider(&http.Client{Transport: upstream}, "https://"+host, osvMinimumInterval)
		if err != nil {
			t.Fatal(err)
		}
		for pass := range 3 {
			if pass == 2 {
				changed = "CVE-2026-2000"
			}
			start := len(upstream.starts[host])
			ctx, cancel := context.WithTimeout(t.Context(), advisoryRefreshTimeout)
			result, err := p.Query(ctx, packages)
			cancel()
			calls := len(upstream.starts[host]) - start
			t.Logf("pass %d: %d requests, %d findings", pass, calls, len(result.Findings))
			if err != nil {
				t.Fatal(err)
			}
			if pass == 0 {
				if result.State == ProviderAvailable || len(result.Findings) != 0 {
					t.Fatal("incomplete refresh published partial data")
				}
				continue
			}
			if result.State != ProviderAvailable || len(result.Findings) != 100 || pass == 2 && calls != 2 {
				t.Fatal("did not resume or revalidate the changed advisory")
			}
		}
	})
}
