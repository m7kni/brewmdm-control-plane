package advisory

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/patchcompliance"
)

const (
	nvdMaximumResponseBytes = 64 << 20
	nvdResultsPerPage       = 2000
)

// nvdProvider queries only reviewed, versioned CPE coordinates. It never
// derives a CPE from a cask token at request time.
type nvdProvider struct {
	client      *http.Client
	base        *url.URL
	minInterval time.Duration
	answers     sourceAnswers
	mu          sync.Mutex
	lastRequest time.Time
}

func NewNVDProvider(client *http.Client, endpoint string, minInterval time.Duration) (Provider, error) {
	if client == nil || minInterval < 0 {
		return nil, errors.New("NVD provider configuration is invalid")
	}
	base, err := url.Parse(endpoint)
	if err != nil || !validProviderURL(endpoint) {
		return nil, errors.New("NVD provider endpoint is invalid")
	}
	return &nvdProvider{client: client, base: base, minInterval: minInterval, answers: noAnswers{}}, nil
}

// Query reports what the NVD said about every version. It asks about as many as
// ctx allows and uses the recorded answers for the others.
func (provider *nvdProvider) Query(ctx context.Context, packages []MappedPackage) (ProviderResult, error) {
	if provider == nil || provider.client == nil || provider.base == nil {
		return ProviderResult{Provider: "nvd", State: ProviderUnavailable}, nil
	}
	for _, pkg := range packages {
		if pkg.Identity.Ecosystem != "CPE" || !strings.HasPrefix(pkg.Identity.Name, "cpe:2.3:a:") || pkg.Identity.Version == "" {
			return ProviderResult{}, errors.New("NVD mapped package identity is incomplete")
		}
	}
	known, err := provider.answers.current(ctx, packages)
	if err != nil {
		return ProviderResult{}, err
	}
	// The request spacing allows about twenty versions in one refresh, so they
	// take turns. The version asked longest ago, or never, is next.
	turns := slices.Clone(packages)
	slices.SortStableFunc(turns, func(a, b MappedPackage) int {
		return known[a.Identity].askedAt.Compare(known[b.Identity].askedAt)
	})
	answered := 0
	for _, pkg := range turns {
		incomplete := true
		var findings []Finding
		if version := cpeEscape(pkg.Identity.Version); version != "" {
			// NVD cannot place a non-numeric version in a range, so its silence
			// about one is not a clean result.
			_, numeric := patchcompliance.CompareNumericVersions(pkg.Identity.Version, pkg.Identity.Version)
			incomplete = !numeric
			var state ProviderState
			findings, state = provider.query(ctx, pkg, version, &incomplete)
			if state != ProviderAvailable {
				if answered > 0 && ctx.Err() != nil {
					// Out of time, not refused. The next refresh starts with this version.
					break
				}
				// A version that always fails must not keep the others from their turn.
				if err := provider.answers.asked(ctx, pkg.Identity, time.Now()); err != nil {
					return ProviderResult{}, err
				}
				return ProviderResult{Provider: "nvd", State: state}, nil
			}
			answered++
		}
		now := time.Now()
		answer := sourceAnswer{askedAt: now, answeredAt: now, incomplete: incomplete, findings: findings}
		if err := provider.answers.answered(ctx, pkg.Identity, answer); err != nil {
			return ProviderResult{}, err
		}
		known[pkg.Identity] = answer
	}
	result := ProviderResult{Provider: "nvd", State: ProviderAvailable, Incomplete: map[PackageIdentity]struct{}{}}
	now := time.Now()
	for _, pkg := range packages {
		// A version without an answer, or with an old one, is not clean and
		// resolves nothing. What an old answer reported is still evidence.
		answer := known[pkg.Identity]
		if answer.incomplete || answer.stale(now) {
			result.Incomplete[pkg.Identity] = struct{}{}
		}
		result.Findings = append(result.Findings, answer.findings...)
	}
	return result, nil
}

func (provider *nvdProvider) query(ctx context.Context, pkg MappedPackage, escapedVersion string, incomplete *bool) ([]Finding, ProviderState) {
	type nvdPayload struct {
		ResultsPerPage  int `json:"resultsPerPage"`
		StartIndex      int `json:"startIndex"`
		TotalResults    int `json:"totalResults"`
		Vulnerabilities []struct {
			CVE struct {
				ID             string             `json:"id"`
				Configurations []nvdConfiguration `json:"configurations"`
				Metrics        struct {
					V31 []struct {
						CVSS struct {
							BaseSeverity string `json:"baseSeverity"`
						} `json:"cvssData"`
					} `json:"cvssMetricV31"`
					V30 []struct {
						CVSS struct {
							BaseSeverity string `json:"baseSeverity"`
						} `json:"cvssData"`
					} `json:"cvssMetricV30"`
					V2 []struct {
						BaseSeverity string `json:"baseSeverity"`
					} `json:"cvssMetricV2"`
				} `json:"metrics"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}

	findings := []Finding{}
	seenAppIDs := map[string]bool{}
	startIndex := 0
	for {
		endpoint := *provider.base
		endpoint.Path = strings.TrimSuffix(endpoint.Path, "/") + "/rest/json/cves/2.0"
		query := endpoint.Query()
		query.Set("cpeName", pkg.Identity.Name+":"+escapedVersion+":*:*:*:*:*:*:*")
		query.Set("resultsPerPage", strconv.Itoa(nvdResultsPerPage))
		query.Set("startIndex", strconv.Itoa(startIndex))
		endpoint.RawQuery = query.Encode()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
		if err != nil {
			return nil, ProviderUnavailable
		}
		response, ok := provider.do(request)
		if !ok || response.StatusCode != http.StatusOK {
			if response != nil && response.Body != nil {
				_ = response.Body.Close()
			}
			if ok && response.StatusCode == http.StatusNotFound {
				*incomplete = true
				return findings, ProviderAvailable
			}
			return nil, ProviderUnavailable
		}
		raw, readErr := io.ReadAll(io.LimitReader(response.Body, nvdMaximumResponseBytes+1))
		_ = response.Body.Close()
		var payload nvdPayload
		if readErr != nil || len(raw) > nvdMaximumResponseBytes || json.Unmarshal(raw, &payload) != nil ||
			payload.StartIndex != startIndex || payload.ResultsPerPage != len(payload.Vulnerabilities) ||
			payload.TotalResults < 0 || payload.StartIndex+payload.ResultsPerPage > payload.TotalResults {
			return nil, ProviderUnavailable
		}
		for _, item := range payload.Vulnerabilities {
			if item.CVE.ID == "" {
				return nil, ProviderUnavailable
			}
			affected, fixed := "[]", ""
			if pkg.Identity.Target == "macos" {
				if seenAppIDs[item.CVE.ID] {
					return nil, ProviderUnavailable
				}
				seenAppIDs[item.CVE.ID] = true
				var uncertain bool
				affected, fixed, uncertain = nvdAppApplicability(pkg.Identity, item.CVE.Configurations)
				*incomplete = *incomplete || uncertain
				if affected == "" {
					continue
				}
			}
			severity := ""
			if len(item.CVE.Metrics.V31) > 0 {
				severity = item.CVE.Metrics.V31[0].CVSS.BaseSeverity
			} else if len(item.CVE.Metrics.V30) > 0 {
				severity = item.CVE.Metrics.V30[0].CVSS.BaseSeverity
			} else if len(item.CVE.Metrics.V2) > 0 {
				severity = item.CVE.Metrics.V2[0].BaseSeverity
			}
			findings = append(findings, Finding{AdvisoryID: item.CVE.ID, Severity: severity, AffectedRange: affected, FixedVersion: fixed, Source: "nvd.nist.gov", Identity: pkg.Identity, MappingConfidence: pkg.Mapping.Confidence})
		}
		nextIndex := payload.StartIndex + payload.ResultsPerPage
		if nextIndex == payload.TotalResults {
			break
		}
		if nextIndex <= startIndex {
			return nil, ProviderUnavailable
		}
		startIndex = nextIndex
	}
	return findings, ProviderAvailable
}

func (provider *nvdProvider) do(request *http.Request) (*http.Response, bool) {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	if delay := provider.minInterval - time.Since(provider.lastRequest); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-request.Context().Done():
			return nil, false
		case <-timer.C:
		}
	}
	response, err := provider.client.Do(request)
	provider.lastRequest = time.Now()
	return response, err == nil && response != nil && response.Body != nil
}
