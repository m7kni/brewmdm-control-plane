package advisory

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestNVDMDMAppRequiresStandaloneApplicableMetadata(t *testing.T) {
	const payload = `{"resultsPerPage":3,"startIndex":0,"totalResults":3,"vulnerabilities":[
	  {"cve":{"id":"CVE-2099-1020","configurations":[{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:mozilla:firefox:*:*:*:*:*:macos:*:*","versionEndExcluding":"2.10"}]}]}]}},
	  {"cve":{"id":"CVE-2099-1021","configurations":[{"operator":"AND","nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*"}]},{"operator":"OR","cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:fixture:os:*:*:*:*:*:*:*:*"}]}]}]}},
	  {"cve":{"id":"CVE-2099-1022","configurations":[{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*","versionStartIncluding":"3.0"}]}]}]}}
	]}`
	client := &http.Client{Transport: appFixtureTransport(func(request *http.Request) (*http.Response, error) {
		if got := request.URL.Query().Get("cpeName"); got != "cpe:2.3:a:mozilla:firefox:2.9:*:*:*:*:*:*:*" {
			t.Fatalf("CPE request = %q", got)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(payload))}, nil
	})}
	provider, err := NewNVDProvider(client, "https://advisories.example.test", 0)
	if err != nil {
		t.Fatal(err)
	}
	identity := PackageIdentity{Ecosystem: "CPE", Name: "cpe:2.3:a:mozilla:firefox", Version: "2.9", Target: "macos"}
	result, err := provider.Query(t.Context(), []MappedPackage{{Identity: identity}})
	if err != nil || result.State != ProviderAvailable || len(result.Findings) != 1 {
		t.Fatalf("Query() = %#v, %v; want only the standalone in-range finding", result, err)
	}
	finding := result.Findings[0]
	if finding.AdvisoryID != "CVE-2099-1020" || finding.FixedVersion != "2.10" {
		t.Fatalf("wrong finding or first excluded version: %#v", finding)
	}
	if _, ok := result.Incomplete[identity]; !ok {
		t.Fatal("dependent record must not be counted as clean coverage")
	}
}

type appFixtureTransport func(*http.Request) (*http.Response, error)

func (f appFixtureTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}
