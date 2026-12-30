package advisory

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestNVDProviderQueriesReviewedVersionedCPE(t *testing.T) {
	var starts []int
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/rest/json/cves/2.0" || !strings.Contains(request.URL.Query().Get("cpeName"), "cpe:2.3:a:mozilla:firefox:130.0") {
			t.Fatalf("NVD request = %s", request.URL.String())
		}
		if request.URL.Query().Get("resultsPerPage") != strconv.Itoa(nvdResultsPerPage) {
			t.Fatalf("resultsPerPage = %q", request.URL.Query().Get("resultsPerPage"))
		}
		start, err := strconv.Atoi(request.URL.Query().Get("startIndex"))
		if err != nil {
			t.Fatalf("startIndex = %q", request.URL.Query().Get("startIndex"))
		}
		starts = append(starts, start)
		writer.Header().Set("Content-Type", "application/json")
		switch start {
		case 0:
			_, _ = writer.Write([]byte(`{"resultsPerPage":1,"startIndex":0,"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2026-0001","metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"HIGH"}}]}}}]}`))
		case 1:
			_, _ = writer.Write([]byte(`{"resultsPerPage":1,"startIndex":1,"totalResults":2,"vulnerabilities":[{"cve":{"id":"CVE-2026-0002","metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"MEDIUM"}}]}}}]}`))
		default:
			t.Fatalf("unexpected startIndex %d", start)
		}
	}))
	defer server.Close()
	provider, err := NewNVDProvider(server.Client(), server.URL, 0)
	if err != nil {
		t.Fatal(err)
	}
	mapping := NewCuratedMapper().Map(HomebrewPackage{Kind: "cask", Tap: "homebrew/cask", Token: "firefox", Version: "130.0"})
	result, err := provider.Query(context.Background(), []MappedPackage{{Identity: mapping.Identity, Mapping: mapping}})
	if err != nil || result.State != ProviderAvailable || len(result.Findings) != 2 {
		t.Fatalf("Query() = %#v, %v", result, err)
	}
	if !reflect.DeepEqual(starts, []int{0, 1}) {
		t.Fatalf("start indexes = %v", starts)
	}
	if finding := result.Findings[0]; finding.AdvisoryID != "CVE-2026-0001" || finding.Source != "nvd.nist.gov" || finding.MappingConfidence != ConfidenceCurated {
		t.Fatalf("finding = %#v", finding)
	}
}

func TestNVDProviderQueriesVersionComponents(t *testing.T) {
	mapper := NewCuratedMapper()
	for _, tc := range []struct {
		name, version, component string
		incomplete               bool
	}{
		{name: "numeric", version: "130.0", component: "130.0"},
		{name: "incomparable", version: "latest", component: "latest", incomplete: true},
		{name: "comma", version: "130.0,1", component: `130.0\,1`, incomplete: true},
		{name: "punctuation", version: `1.2-a_b+?*%\`, component: `1.2-a_b\+\?\*\%\\`, incomplete: true},
		{name: "space", version: "1 beta", incomplete: true},
		{name: "reserved marker", version: "-", incomplete: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var requests []string
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				mu.Lock()
				requests = append(requests, request.URL.Query().Get("cpeName"))
				mu.Unlock()
				_, _ = writer.Write([]byte(`{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}`))
			}))
			t.Cleanup(server.Close)
			provider, err := NewNVDProvider(server.Client(), server.URL, 0)
			if err != nil {
				t.Fatal(err)
			}
			mapping := mapper.Map(HomebrewPackage{Kind: "cask", Tap: "homebrew/cask", Token: "firefox", Version: tc.version})
			result, err := provider.Query(t.Context(), []MappedPackage{{Identity: mapping.Identity, Mapping: mapping}})
			if err != nil || result.State != ProviderAvailable || len(result.Findings) != 0 {
				t.Fatalf("Query(%q) = %#v, %v", tc.version, result, err)
			}
			if _, incomplete := result.Incomplete[mapping.Identity]; incomplete != tc.incomplete {
				t.Errorf("version %q incomplete = %t, want %t", tc.version, incomplete, tc.incomplete)
			}
			var want []string
			if tc.component != "" {
				want = []string{"cpe:2.3:a:mozilla:firefox:" + tc.component + ":*:*:*:*:*:*:*"}
			}
			mu.Lock()
			defer mu.Unlock()
			if !reflect.DeepEqual(requests, want) {
				t.Errorf("NVD cpeName requests = %q, want %q", requests, want)
			}
		})
	}
}

func TestNVDProviderReportsUpstreamFailures(t *testing.T) {
	packages := firefoxVersions(1)
	for _, tc := range []struct {
		name   string
		status int
	}{
		{name: "forbidden", status: http.StatusForbidden},
		{name: "rate limited", status: http.StatusTooManyRequests},
		{name: "unavailable", status: http.StatusServiceUnavailable},
		{name: "network error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.status == 0 {
					panic(http.ErrAbortHandler) // Close the connection without a response.
				}
				w.WriteHeader(tc.status)
			}))
			t.Cleanup(server.Close)
			provider, err := NewNVDProvider(server.Client(), server.URL, 0)
			if err != nil {
				t.Fatal(err)
			}
			result, err := provider.Query(t.Context(), packages)
			if err != nil || result.State != ProviderUnavailable {
				t.Fatalf("Query() = %#v, %v; want unavailable", result, err)
			}
		})
	}
}

func TestRoutedProviderKeepsUnrelatedProviderInputsSeparate(t *testing.T) {
	osv := &recordingProvider{name: "osv", findings: []Finding{{AdvisoryID: "CVE-2026-0003"}}}
	nvd := &recordingProvider{name: "nvd", findings: []Finding{{AdvisoryID: "CVE-2026-0004"}}}
	provider, err := NewRoutedProvider(map[string]Provider{"OSS-Fuzz": osv, "CPE": nvd})
	if err != nil {
		t.Fatal(err)
	}
	packages := []MappedPackage{
		{Identity: PackageIdentity{Ecosystem: "OSS-Fuzz", Name: "curl", Version: "1"}},
		{Identity: PackageIdentity{Ecosystem: "CPE", Name: "cpe:2.3:a:vendor:app", Version: "2"}},
	}
	result, err := provider.Query(context.Background(), packages)
	if err != nil {
		t.Fatal(err)
	}
	if len(osv.packages) != 1 || osv.packages[0].Identity.Ecosystem != "OSS-Fuzz" || len(nvd.packages) != 1 || nvd.packages[0].Identity.Ecosystem != "CPE" {
		t.Fatalf("routes: osv=%#v nvd=%#v", osv.packages, nvd.packages)
	}
	if len(result.Findings) != 2 || result.Findings[0].AdvisoryID != "CVE-2026-0004" || result.Findings[1].AdvisoryID != "CVE-2026-0003" {
		t.Fatalf("merged findings = %#v, want NVD's before OSV's", result.Findings)
	}
}

func TestRoutedProviderContinuesAfterProviderFailure(t *testing.T) {
	osv := &recordingProvider{name: "osv", findings: []Finding{{AdvisoryID: "CVE-2026-0003"}}}
	nvd := &recordingProvider{name: "nvd", err: errors.New("unavailable")}
	provider, err := NewRoutedProvider(map[string]Provider{"OSS-Fuzz": osv, "CPE": nvd})
	if err != nil {
		t.Fatal(err)
	}
	result, err := provider.Query(context.Background(), []MappedPackage{
		{Identity: PackageIdentity{Ecosystem: "OSS-Fuzz", Name: "curl", Version: "1"}},
		{Identity: PackageIdentity{Ecosystem: "CPE", Name: "cpe:2.3:a:vendor:app", Version: "2"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(nvd.packages) != 1 || len(osv.packages) != 1 || result.State != ProviderUnavailable || len(result.Findings) != 1 {
		t.Fatalf("Query() = %#v", result)
	}
	if result.ProviderStates["nvd"] != ProviderUnavailable || result.ProviderStates["osv"] != ProviderAvailable {
		t.Fatalf("provider states = %#v", result.ProviderStates)
	}
	if _, ok := result.ProviderStates[""]; ok {
		t.Fatalf("provider states contain an empty key: %#v", result.ProviderStates)
	}
}

// recordingProvider belongs to one route, so nothing it records is shared.
type recordingProvider struct {
	name     string
	packages []MappedPackage
	findings []Finding
	err      error
}

func (provider *recordingProvider) Query(_ context.Context, packages []MappedPackage) (ProviderResult, error) {
	provider.packages = append(provider.packages, packages...)
	return ProviderResult{Provider: provider.name, State: ProviderAvailable, Findings: provider.findings}, provider.err
}
