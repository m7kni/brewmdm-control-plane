package advisory

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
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

func TestNVDProviderReportsAnIncomparableCaskVersionAsIncomplete(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}`))
	}))
	defer server.Close()
	provider, err := NewNVDProvider(server.Client(), server.URL, 0)
	if err != nil {
		t.Fatal(err)
	}
	for version, want := range map[string]bool{"130.0": false, "latest": true} {
		mapping := NewCuratedMapper().Map(HomebrewPackage{Kind: "cask", Tap: "homebrew/cask", Token: "firefox", Version: version})
		result, err := provider.Query(context.Background(), []MappedPackage{{Identity: mapping.Identity, Mapping: mapping}})
		if err != nil || result.State != ProviderAvailable || len(result.Findings) != 0 {
			t.Fatalf("Query(%s) = %#v, %v", version, result, err)
		}
		if _, incomplete := result.Incomplete[mapping.Identity]; incomplete != want {
			t.Errorf("version %s incomplete = %t, want %t", version, incomplete, want)
		}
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
