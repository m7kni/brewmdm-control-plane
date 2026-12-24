package advisory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/patchcompliance"
)

const (
	osvMaximumResponseBytes = 1 << 20
	osvBatchSize            = 100
)

type osvProvider struct {
	client      *http.Client
	baseURL     *url.URL
	minInterval time.Duration
	mu          sync.Mutex
	lastRequest time.Time

	// Only a fresh batch response can authorise reuse of a detail. Keep the
	// original bytes so the memory budget does not depend on decoded slice sizes.
	cacheMu    sync.Mutex
	cache      map[string]json.RawMessage
	cacheBytes int
}

// Preserve the supplied endpoints when encoding range evidence, without
// emitting an empty endpoint for event kinds the source did not report.
type osvEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

type osvRange struct {
	Type   string     `json:"type"`
	Events []osvEvent `json:"events"`
}

type osvAffected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	EcosystemSpecific struct {
		Severity string `json:"severity"`
	} `json:"ecosystem_specific"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Ranges   []osvRange `json:"ranges"`
	Versions []string   `json:"versions"`
}

type osvDocument struct {
	Modified string        `json:"modified"`
	ID       string        `json:"id"`
	Aliases  []string      `json:"aliases"`
	Affected []osvAffected `json:"affected"`
}

type osvMatch struct {
	finding Finding
	ranges  []osvRange
	aliases []string
}

// NewOSVProvider constructs the live OSV.dev implementation. A caller may
// use a test endpoint, but production configuration should use api.osv.dev.
// minInterval is applied to every batch and detail request.
func NewOSVProvider(client *http.Client, endpoint string, minInterval time.Duration) (Provider, error) {
	if client == nil || minInterval < 0 {
		return nil, errors.New("OSV provider configuration is invalid")
	}
	base, err := url.Parse(endpoint)
	if err != nil || base.Scheme == "" || base.Host == "" || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("OSV provider endpoint is invalid")
	}
	return &osvProvider{client: client, baseURL: base, minInterval: minInterval}, nil
}

func (provider *osvProvider) Query(ctx context.Context, packages []MappedPackage) (ProviderResult, error) {
	if provider == nil || provider.client == nil || provider.baseURL == nil {
		return ProviderResult{Provider: "osv", State: ProviderUnavailable}, nil
	}
	if len(packages) == 0 {
		return ProviderResult{Provider: "osv", State: ProviderAvailable}, nil
	}
	for _, pkg := range packages {
		if pkg.Identity.Ecosystem == "" || pkg.Identity.Name == "" || pkg.Identity.Version == "" {
			return ProviderResult{}, errors.New("mapped package identity is incomplete")
		}
	}

	result := ProviderResult{Provider: "osv", State: ProviderAvailable, Incomplete: map[PackageIdentity]struct{}{}}
	// OSV matches the version against the releases inside each advisory's range.
	// A version it does not recognise gets the same empty answer as an unaffected
	// release, so only a numeric release can be reported clean. Do not ask about
	// a HEAD build: the digits in its commit could match an unrelated release.
	releases := make([]MappedPackage, 0, len(packages))
	for _, pkg := range packages {
		if _, ok := patchcompliance.CompareNumericVersions(pkg.Identity.Version, pkg.Identity.Version); !ok {
			result.Incomplete[pkg.Identity] = struct{}{}
		}
		if !strings.HasPrefix(pkg.Identity.Version, "HEAD") {
			releases = append(releases, pkg)
		}
	}
	details := make(map[string]osvDocument)
	for start := 0; start < len(releases); start += osvBatchSize {
		end := min(start+osvBatchSize, len(releases))
		batch, state := provider.queryBatch(ctx, releases[start:end], details, result.Incomplete)
		if state != ProviderAvailable {
			return ProviderResult{Provider: "osv", State: state}, nil
		}
		result.Findings = append(result.Findings, batch...)
	}
	return result, nil
}

func (provider *osvProvider) queryBatch(ctx context.Context, packages []MappedPackage, details map[string]osvDocument, incomplete map[PackageIdentity]struct{}) ([]Finding, ProviderState) {
	type packageRequest struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	}
	type queryRequest struct {
		Package packageRequest `json:"package"`
		Version string         `json:"version"`
	}
	type batchRequest struct {
		Queries []queryRequest `json:"queries"`
	}
	requests := make([]queryRequest, 0, len(packages))
	for _, pkg := range packages {
		requests = append(requests, queryRequest{Package: packageRequest{Ecosystem: pkg.Identity.Ecosystem, Name: pkg.Identity.Name}, Version: pkg.Identity.Version})
	}
	body, err := json.Marshal(batchRequest{Queries: requests})
	if err != nil {
		return nil, ProviderUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, provider.url("/v1/querybatch"), bytes.NewReader(body))
	if err != nil {
		return nil, ProviderUnavailable
	}
	request.Header.Set("Content-Type", "application/json")
	response, ok := provider.do(request)
	if !ok || response.StatusCode != http.StatusOK {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return nil, ProviderUnavailable
	}
	defer func() { _ = response.Body.Close() }()
	var decoded struct {
		Results []struct {
			Vulns []struct {
				ID       string `json:"id"`
				Modified string `json:"modified"`
			} `json:"vulns"`
			NextPageToken string `json:"next_page_token"`
		} `json:"results"`
	}
	if !decodeBounded(response.Body, &decoded) || len(decoded.Results) != len(packages) {
		return nil, ProviderUnavailable
	}
	var findings []Finding
	for index, queryResult := range decoded.Results {
		if queryResult.NextPageToken != "" {
			incomplete[packages[index].Identity] = struct{}{}
		}
		matches := make(map[string]osvMatch, len(queryResult.Vulns))
		for _, vulnerability := range queryResult.Vulns {
			if vulnerability.ID == "" {
				return nil, ProviderUnavailable
			}
			if _, matched := matches[vulnerability.ID]; matched {
				continue
			}
			detail, present := details[vulnerability.ID]
			if !present {
				var state ProviderState
				detail, state = provider.vulnerability(ctx, vulnerability.ID, vulnerability.Modified)
				if state != ProviderAvailable {
					return nil, state
				}
				details[vulnerability.ID] = detail
			}
			match, state := matchOSVPackage(detail, packages[index])
			if state != ProviderAvailable {
				return nil, state
			}
			matches[vulnerability.ID] = match
		}
		findings = append(findings, deduplicateOSVMatches(matches)...)
	}
	return findings, ProviderAvailable
}

func (provider *osvProvider) vulnerability(ctx context.Context, advisoryID, modified string) (osvDocument, ProviderState) {
	_, dateErr := time.Parse(time.RFC3339Nano, modified)
	if dateErr == nil {
		provider.cacheMu.Lock()
		raw := provider.cache[advisoryID]
		provider.cacheMu.Unlock()
		var cached osvDocument
		if len(raw) > 0 && json.Unmarshal(raw, &cached) == nil && cached.Modified == modified {
			return cached, ProviderAvailable
		}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, provider.url("/v1/vulns/"+url.PathEscape(advisoryID)), nil)
	if err != nil {
		return osvDocument{}, ProviderUnavailable
	}
	response, ok := provider.do(request)
	if !ok || response.StatusCode != http.StatusOK {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return osvDocument{}, ProviderUnavailable
	}
	defer func() { _ = response.Body.Close() }()
	var decoded osvDocument
	var raw json.RawMessage
	if !decodeBounded(response.Body, &raw) || json.Unmarshal(raw, &decoded) != nil || decoded.ID != advisoryID {
		return osvDocument{}, ProviderUnavailable
	}
	if dateErr == nil && decoded.Modified == modified {
		// Bound retained data across refreshes. Missing or changed revisions always
		// require a new paced read, even after a previous pass timed out.
		const maxCacheBytes = 8 * osvMaximumResponseBytes
		provider.cacheMu.Lock()
		if provider.cache == nil || provider.cacheBytes+len(raw) > maxCacheBytes {
			provider.cache = make(map[string]json.RawMessage)
			provider.cacheBytes = 0
		}
		provider.cacheBytes += len(raw) - len(provider.cache[advisoryID])
		provider.cache[advisoryID] = raw
		provider.cacheMu.Unlock()
	}
	return decoded, ProviderAvailable
}

func matchOSVPackage(decoded osvDocument, pkg MappedPackage) (osvMatch, ProviderState) {
	matching := make([]osvAffected, 0, 1)
	for _, affected := range decoded.Affected {
		if affected.Package.Ecosystem != pkg.Identity.Ecosystem || affected.Package.Name != pkg.Identity.Name {
			continue
		}
		matching = append(matching, affected)
	}
	if len(matching) == 0 {
		// A repository PURL is metadata, not proof of the queried package identity.
		return osvMatch{}, ProviderUnavailable
	}
	versionSpecific := matching[:0]
	for _, affected := range matching {
		for _, version := range affected.Versions {
			if version == pkg.Identity.Version {
				versionSpecific = append(versionSpecific, affected)
				break
			}
		}
	}
	if len(versionSpecific) != 0 {
		matching = versionSpecific
	}
	severity := ""
	ranges := make([]osvRange, 0)
	for _, affected := range matching {
		if severity == "" {
			severity = affected.EcosystemSpecific.Severity
			if severity == "" {
				severity = affected.DatabaseSpecific.Severity
			}
		}
		ranges = append(ranges, affected.Ranges...)
	}
	finding := Finding{AdvisoryID: decoded.ID, Severity: severity, FixedVersion: fixedVersionForPackage(ranges, pkg.Identity.Version), Source: "osv.dev", Identity: pkg.Identity, MappingConfidence: pkg.Mapping.Confidence}
	return osvMatch{finding: finding, ranges: ranges, aliases: decoded.Aliases}, ProviderAvailable
}

// deduplicateOSVMatches groups explicitly linked IDs only after each returned
// record has matched the same batch position. A shared PURL does not make two
// advisories aliases, and an alias alone cannot supply a finding or its ID.
func deduplicateOSVMatches(matches map[string]osvMatch) []Finding {
	parents := make(map[string]string)
	root := func(id string) string {
		for parents[id] != "" {
			parent := parents[id]
			if grandparent := parents[parent]; grandparent != "" {
				parents[id] = grandparent
			}
			id = parent
		}
		return id
	}
	for id, match := range matches {
		for _, alias := range match.aliases {
			if alias == "" {
				continue
			}
			if a, b := root(id), root(alias); a != b {
				parents[b] = a
			}
		}
	}
	groups := make(map[string][]string)
	for id := range matches {
		key := root(id)
		groups[key] = append(groups[key], id)
	}
	var findings []Finding
	for _, group := range groups {
		slices.Sort(group)
		// Prefer an actual returned CVE ID so the existing enrichment path can
		// still recognise it. Otherwise use the lowest returned ID.
		canonical := group[0]
		for _, id := range group {
			if strings.HasPrefix(id, "CVE-") {
				canonical = id
				break
			}
		}
		match := matches[canonical]
		finding := match.finding
		if len(group) == 1 {
			finding.AffectedRange = encodeRanges(match.ranges)
		} else {
			finding = mergeOSVMatches(finding, group, matches)
		}
		findings = append(findings, finding)
	}
	slices.SortFunc(findings, func(a, b Finding) int { return strings.Compare(a.AdvisoryID, b.AdvisoryID) })
	return findings
}

func mergeOSVMatches(finding Finding, ids []string, matches map[string]osvMatch) Finding {
	var ranges []string
	severities := make([]string, 0, len(ids))
	for _, id := range ids {
		match := matches[id]
		severities = append(severities, match.finding.Severity)
		if finding.FixedVersion != match.finding.FixedVersion {
			finding.FixedVersion = ""
		}
		for _, affected := range match.ranges {
			ranges = append(ranges, encodeRanges(affected))
		}
	}
	worst := patchcompliance.Worst(severities)
	if patchcompliance.Grade(finding.Severity) != worst {
		for _, severity := range severities {
			if patchcompliance.Grade(severity) == worst {
				finding.Severity = severity
				break
			}
		}
	}
	slices.Sort(ranges)
	finding.AffectedRange = "[" + strings.Join(slices.Compact(ranges), ",") + "]"
	return finding
}

func (provider *osvProvider) do(request *http.Request) (*http.Response, bool) {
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

func (provider *osvProvider) url(path string) string {
	base := *provider.baseURL
	base.Path = strings.TrimSuffix(base.Path, "/") + path
	return base.String()
}

func decodeBounded(reader io.Reader, target any) bool {
	raw, err := io.ReadAll(io.LimitReader(reader, osvMaximumResponseBytes+1))
	if err != nil || len(raw) > osvMaximumResponseBytes {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(target); err != nil {
		return false
	}
	var trailing any
	return decoder.Decode(&trailing) == io.EOF
}

// fixedVersionForPackage returns a fixed endpoint only when numeric ordering
// proves exactly one ECOSYSTEM range contains the installed version. OSV's
// querybatch response establishes that a version is affected, but it does not
// make an ecosystem-specific version ordering available to this provider.
func fixedVersionForPackage(ranges []osvRange, version string) string {
	fixed := ""
	matching := 0
	for _, versionRange := range ranges {
		contains, candidate := fixedVersionForRange(version, versionRange)
		if !contains {
			continue
		}
		matching++
		if matching > 1 || candidate == "" {
			return ""
		}
		fixed = candidate
	}
	return fixed
}

func fixedVersionForRange(version string, versionRange osvRange) (bool, string) {
	if versionRange.Type != "ECOSYSTEM" {
		return false, ""
	}
	if _, ok := patchcompliance.CompareNumericVersions(version, version); !ok {
		return false, ""
	}
	open := false
	for _, event := range versionRange.Events {
		if event.Introduced != "" {
			comparison, ok := patchcompliance.CompareNumericVersions(version, event.Introduced)
			if !ok {
				return false, ""
			}
			open = comparison >= 0
		}
		if event.Fixed != "" {
			comparison, ok := patchcompliance.CompareNumericVersions(version, event.Fixed)
			if !ok {
				return false, ""
			}
			if open && comparison < 0 {
				return true, event.Fixed
			}
			open = false
		}
		if event.LastAffected != "" {
			comparison, ok := patchcompliance.CompareNumericVersions(version, event.LastAffected)
			if !ok {
				return false, ""
			}
			if open && comparison <= 0 {
				return true, ""
			}
			open = false
		}
	}
	return open, ""
}

func encodeRanges(ranges any) string {
	raw, err := json.Marshal(ranges)
	if err != nil {
		return ""
	}
	return string(raw)
}

var _ Provider = (*osvProvider)(nil)
