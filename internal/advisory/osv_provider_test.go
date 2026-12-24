package advisory

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOSVProviderBatchesOnlyPackageCoordinatesAndReturnsFindings(t *testing.T) {
	var batchBody string
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/v1/querybatch":
			if request.Method != http.MethodPost {
				t.Fatalf("batch method = %s, want POST", request.Method)
			}
			var body map[string]any
			if err := json.NewDecoder(request.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(body)
			batchBody = string(raw)
			_ = json.NewEncoder(writer).Encode(map[string]any{"results": []any{map[string]any{"vulns": []any{map[string]any{"id": "OSV-EXAMPLE"}}}, map[string]any{}}})
		case "/v1/vulns/OSV-EXAMPLE":
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"id": "OSV-EXAMPLE",
				"affected": []any{map[string]any{
					"package":            map[string]any{"ecosystem": "OSS-Fuzz", "name": "curl"},
					"ecosystem_specific": map[string]any{"severity": "HIGH"},
					"ranges":             []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]any{"introduced": "0"}, map[string]any{"fixed": "8.10.2"}}}},
				}},
			})
		default:
			t.Fatalf("unexpected OSV path %q", request.URL.Path)
		}
	}))
	defer server.Close()

	provider, err := NewOSVProvider(server.Client(), server.URL, 0)
	if err != nil {
		t.Fatal(err)
	}
	result, err := provider.Query(context.Background(), []MappedPackage{
		{Identity: PackageIdentity{Ecosystem: "OSS-Fuzz", Name: "curl", Version: "8.10.1"}, Mapping: Mapping{Confidence: ConfidenceCurated, Provenance: "curated", CatalogueVersion: "2026-08-11.1"}},
		{Identity: PackageIdentity{Ecosystem: "OSS-Fuzz", Name: "sqlite", Version: "3.46.1"}, Mapping: Mapping{Confidence: ConfidenceCurated, Provenance: "curated", CatalogueVersion: "2026-08-11.1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.State != ProviderAvailable || len(result.Findings) != 1 {
		t.Fatalf("result = %#v, want available one finding", result)
	}
	if finding := result.Findings[0]; finding.AdvisoryID != "OSV-EXAMPLE" || finding.Severity != "HIGH" || finding.FixedVersion != "8.10.2" || finding.MappingConfidence != ConfidenceCurated {
		t.Fatalf("finding = %#v", finding)
	}
	if strings.Contains(strings.ToLower(batchBody), "device") || strings.Contains(batchBody, "curated") {
		t.Fatalf("OSV batch body disclosed non-package data: %s", batchBody)
	}
}

func TestOSVProviderDistinguishesZeroFindingsFromUnavailable(t *testing.T) {
	zero := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(writer).Encode(map[string]any{"results": []any{map[string]any{}}})
	}))
	defer zero.Close()
	provider, err := NewOSVProvider(zero.Client(), zero.URL, time.Nanosecond)
	if err != nil {
		t.Fatal(err)
	}
	input := []MappedPackage{{Identity: PackageIdentity{Ecosystem: "OSS-Fuzz", Name: "curl", Version: "8.10.1"}}}
	result, err := provider.Query(context.Background(), input)
	if err != nil || result.State != ProviderAvailable || len(result.Findings) != 0 {
		t.Fatalf("zero result = %#v, %v; want available with no findings", result, err)
	}

	unavailable, err := NewOSVProvider(&http.Client{Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) { return nil, context.DeadlineExceeded })}, "https://api.osv.dev", 0)
	if err != nil {
		t.Fatal(err)
	}
	result, err = unavailable.Query(context.Background(), input)
	if err != nil || result.State != ProviderUnavailable || len(result.Findings) != 0 {
		t.Fatalf("unavailable result = %#v, %v; want unavailable with no findings", result, err)
	}
}

func TestOSVProviderCachesDetailPerAdvisoryDuringOneRefresh(t *testing.T) {
	detailCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/v1/querybatch":
			_ = json.NewEncoder(writer).Encode(map[string]any{"results": []any{
				map[string]any{"vulns": []any{map[string]any{"id": "OSV-SHARED"}}},
				map[string]any{"vulns": []any{map[string]any{"id": "OSV-SHARED"}}},
			}})
		case "/v1/vulns/OSV-SHARED":
			detailCalls++
			_ = json.NewEncoder(writer).Encode(map[string]any{
				"id": "OSV-SHARED",
				"affected": []any{map[string]any{
					"package": map[string]any{"ecosystem": "OSS-Fuzz", "name": "curl"},
					"ranges":  []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]any{"introduced": "0"}, map[string]any{"fixed": "9.0"}}}},
				}},
			})
		default:
			t.Fatalf("unexpected path %q", request.URL.Path)
		}
	}))
	defer server.Close()
	provider, err := NewOSVProvider(server.Client(), server.URL, 0)
	if err != nil {
		t.Fatal(err)
	}
	result, err := provider.Query(context.Background(), []MappedPackage{
		{Identity: PackageIdentity{Ecosystem: "OSS-Fuzz", Name: "curl", Version: "8.0"}},
		{Identity: PackageIdentity{Ecosystem: "OSS-Fuzz", Name: "curl", Version: "8.1"}},
	})
	if err != nil || result.State != ProviderAvailable || len(result.Findings) != 2 || detailCalls != 1 {
		t.Fatalf("result=%#v err=%v detailCalls=%d; want two findings from one detail request", result, err, detailCalls)
	}
}

func TestOSVProviderSelectsFixedVersionOnlyFromContainingRange(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/v1/querybatch" {
			_ = json.NewEncoder(writer).Encode(map[string]any{"results": []any{map[string]any{"vulns": []any{map[string]any{"id": "OSV-MULTI"}}}}})
			return
		}
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"id": "OSV-MULTI",
			"affected": []any{map[string]any{
				"package": map[string]any{"ecosystem": "OSS-Fuzz", "name": "curl"},
				"ranges": []any{
					map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]any{"introduced": "7.0"}, map[string]any{"fixed": "7.9"}}},
					map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]any{"introduced": "8.0"}, map[string]any{"fixed": "8.9"}}},
				},
			}},
		})
	}))
	defer server.Close()
	provider, err := NewOSVProvider(server.Client(), server.URL, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, testCase := range []struct {
		name    string
		version string
		fixed   string
	}{
		{name: "containing numeric range", version: "8.5", fixed: "8.9"},
		{name: "unestablishable version ordering", version: "8.5_1", fixed: ""},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			result, err := provider.Query(context.Background(), []MappedPackage{{Identity: PackageIdentity{Ecosystem: "OSS-Fuzz", Name: "curl", Version: testCase.version}}})
			if err != nil || result.State != ProviderAvailable || len(result.Findings) != 1 || result.Findings[0].FixedVersion != testCase.fixed {
				t.Fatalf("result=%#v err=%v; fixed version = %q, want %q", result, err, result.Findings[0].FixedVersion, testCase.fixed)
			}
		})
	}
}

func TestOSVProviderDeduplicatesPackageMatchesWithRepositoryPURLMetadata(t *testing.T) {
	t.Parallel()
	const repositoryPURL = `"purl":"pkg:github/synthetic/widget"`
	const affectedPackage = `{"ecosystem":"OSS-Fuzz","name":"widget",` + repositoryPURL + `}`
	const firstRange = `{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"fixed":"2.0"}]}`
	const secondRange = `{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"fixed":"3.0"}]}`
	details := map[string]string{
		"OSV-SYNTH-A":     `{"id":"OSV-SYNTH-A","aliases":["OSV-SYNTH-B","CVE-SYNTHETIC"],"affected":[{"package":` + affectedPackage + `,"ranges":[` + firstRange + `],"database_specific":{"severity":"MEDIUM"}}]}`,
		"OSV-SYNTH-B":     `{"id":"OSV-SYNTH-B","aliases":["OSV-SYNTH-C"],"affected":[{"package":` + affectedPackage + `,"ranges":[` + secondRange + `],"database_specific":{"severity":"HIGH"}}]}`,
		"OSV-SYNTH-C":     `{"id":"OSV-SYNTH-C","affected":[{"package":` + affectedPackage + `,"ranges":[` + firstRange + `]}]}`,
		"OSV-SYNTH-D":     `{"id":"OSV-SYNTH-D","affected":[{"package":` + affectedPackage + `,"ranges":[` + firstRange + `]}]}`,
		"OSV-SYNTH-OTHER": `{"id":"OSV-SYNTH-OTHER","affected":[{"package":{"ecosystem":"OSS-Fuzz","name":"other",` + repositoryPURL + `}}]}`,
		"OSV-SYNTH-PURL":  `{"id":"OSV-SYNTH-PURL","affected":[{"package":{` + repositoryPURL + `}}]}`,
	}
	for _, tc := range []struct {
		name string
		ids  []string
		want ProviderState
	}{
		{"forward order", []string{"OSV-SYNTH-A", "OSV-SYNTH-B", "OSV-SYNTH-C", "OSV-SYNTH-D", "OSV-SYNTH-A"}, ProviderAvailable},
		{"reverse order", []string{"OSV-SYNTH-D", "OSV-SYNTH-C", "OSV-SYNTH-B", "OSV-SYNTH-A", "OSV-SYNTH-A"}, ProviderAvailable},
		{"different package with same PURL", []string{"OSV-SYNTH-OTHER"}, ProviderUnavailable},
		{"PURL supplies no reviewed package coordinate", []string{"OSV-SYNTH-PURL"}, ProviderUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripperFunc(func(request *http.Request) (*http.Response, error) {
				body := ""
				if request.URL.Path == "/v1/querybatch" {
					var refs []map[string]string
					for _, id := range tc.ids {
						refs = append(refs, map[string]string{"id": id})
					}
					encoded, err := json.Marshal(refs)
					if err != nil {
						t.Fatal(err)
					}
					body = `{"results":[{"vulns":` + string(encoded) + `}]}`
				} else {
					body = details[strings.TrimPrefix(request.URL.Path, "/v1/vulns/")]
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			provider, err := NewOSVProvider(client, "https://osv.example.test", 0)
			if err != nil {
				t.Fatal(err)
			}
			identity := PackageIdentity{Ecosystem: "OSS-Fuzz", Name: "widget", Version: "1.5"}
			result, err := provider.Query(t.Context(), []MappedPackage{{Identity: identity, Mapping: Mapping{Confidence: ConfidenceCurated}}})
			if err != nil || result.State != tc.want {
				t.Fatalf("Query() = %#v, %v; want state %q", result, err, tc.want)
			}
			if tc.want == ProviderUnavailable {
				if len(result.Findings) != 0 {
					t.Fatalf("unavailable result kept findings: %#v", result.Findings)
				}
				return
			}
			want := []Finding{
				{AdvisoryID: "OSV-SYNTH-A", Identity: identity, MappingConfidence: ConfidenceCurated, Severity: "HIGH", Source: "osv.dev", AffectedRange: "[" + firstRange + "," + secondRange + "]"},
				{AdvisoryID: "OSV-SYNTH-D", Identity: identity, MappingConfidence: ConfidenceCurated, Source: "osv.dev", AffectedRange: "[" + firstRange + "]", FixedVersion: "2.0"},
			}
			if !slices.Equal(result.Findings, want) {
				t.Fatalf("findings = %#v; want %#v", result.Findings, want)
			}
		})
	}
}

func TestOSVProviderReportsAnUnfinishedAnswerAsIncomplete(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(writer, `{"results":[{"next_page_token":"more"},{}]}`)
	}))
	defer server.Close()
	provider, err := NewOSVProvider(server.Client(), server.URL, 0)
	if err != nil {
		t.Fatal(err)
	}
	unfinished := PackageIdentity{Ecosystem: "OSS-Fuzz", Name: "curl", Version: "8.10.1"}
	finished := PackageIdentity{Ecosystem: "OSS-Fuzz", Name: "sqlite", Version: "3.46.1"}
	result, err := provider.Query(context.Background(), []MappedPackage{{Identity: unfinished}, {Identity: finished}})
	if err != nil || result.State != ProviderAvailable || len(result.Findings) != 0 {
		t.Fatalf("result = %#v, %v", result, err)
	}
	_, first := result.Incomplete[unfinished]
	_, second := result.Incomplete[finished]
	if !first || second {
		t.Fatalf("incomplete = %#v, want only the unfinished answer", result.Incomplete)
	}
}

func TestConfiguredDisabledProviderMakesNoOutboundRequest(t *testing.T) {
	provider, err := NewConfiguredProvider(&http.Client{Transport: roundTripperFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("disabled provider made an outbound request")
		return nil, nil
	})}, ProviderConfig{Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	result, err := provider.Query(context.Background(), []MappedPackage{{Identity: PackageIdentity{Ecosystem: "OSS-Fuzz", Name: "curl", Version: "8.10.1"}}})
	if err != nil || result.State != ProviderDisabled {
		t.Fatalf("disabled result = %#v, %v", result, err)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (fn roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}
