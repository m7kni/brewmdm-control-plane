package catalogue

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

const homebrewEnrichmentBaseURL = "https://formulae.brew.sh/api"

// HomebrewEnrichmentRefreshCadence matches the public API's observed
// Cache-Control max-age. Entries are refreshed on the first catalogue read
// after this interval; browsers never contact the upstream API.
const HomebrewEnrichmentRefreshCadence = 10 * time.Minute

// errHomebrewEnrichmentMissing is fetch's answer to a 404: the public index does
// not list the entry, which is not an upstream fault.
var errHomebrewEnrichmentMissing = errors.New("homebrew enrichment entry not found")

const (
	homebrewEnrichmentRetryDelay    = time.Minute
	homebrewEnrichmentConcurrency   = 8
	homebrewEnrichmentOverallBudget = 5 * time.Second
	maxEnrichmentResponseBytes      = 1 << 20
	maxEnrichmentCacheEntries       = 4096
)

type catalogueEnricher interface {
	enrich(context.Context, []Entry) []Entry
}

type homebrewEnrichmentCache struct {
	client  *http.Client
	baseURL string
	ttl     time.Duration
	budget  time.Duration
	now     func() time.Time

	mu               sync.Mutex
	entries          map[string]cachedHomebrewEnrichment
	unavailableUntil time.Time
}

type cachedHomebrewEnrichment struct {
	value     homebrewEnrichment
	expiresAt time.Time
	// missing records that the public index does not know the entry. It is
	// remembered for the normal ttl and never opens the breaker.
	missing bool
}

type homebrewEnrichment struct {
	displayName      string
	description      *string
	homepage         *string
	availableVersion *string
	popularity       *GlobalPopularity
}

type homebrewFormulaResponse struct {
	Name        string  `json:"name"`
	Description *string `json:"desc"`
	Homepage    *string `json:"homepage"`
	Versions    struct {
		Stable *string `json:"stable"`
	} `json:"versions"`
	Analytics struct {
		InstallOnRequest map[string]map[string]int64 `json:"install_on_request"`
	} `json:"analytics"`
}

type homebrewCaskResponse struct {
	Token       string   `json:"token"`
	Names       []string `json:"name"`
	Description *string  `json:"desc"`
	Homepage    *string  `json:"homepage"`
	Version     *string  `json:"version"`
	Analytics   struct {
		Install map[string]map[string]int64 `json:"install"`
	} `json:"analytics"`
}

func newDefaultHomebrewEnrichmentCache() *homebrewEnrichmentCache {
	return newHomebrewEnrichmentCache(&http.Client{Transport: obs.OutboundTransport(nil), Timeout: 5 * time.Second}, homebrewEnrichmentBaseURL, HomebrewEnrichmentRefreshCadence, time.Now)
}

func newHomebrewEnrichmentCache(client *http.Client, baseURL string, ttl time.Duration, now func() time.Time) *homebrewEnrichmentCache {
	if client != nil {
		copyClient := *client
		copyClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &copyClient
	}
	return &homebrewEnrichmentCache{client: client, baseURL: strings.TrimRight(baseURL, "/"), ttl: ttl, budget: homebrewEnrichmentOverallBudget, now: now, entries: make(map[string]cachedHomebrewEnrichment)}
}

func (cache *homebrewEnrichmentCache) enrich(ctx context.Context, entries []Entry) []Entry {
	result := append([]Entry(nil), entries...)
	if cache == nil || cache.client == nil || cache.now == nil || cache.ttl <= 0 || cache.budget <= 0 {
		return result
	}
	ctx, cancel := context.WithTimeout(ctx, cache.budget)
	defer cancel()
	indices := make(chan int)
	var workers sync.WaitGroup
	for range min(homebrewEnrichmentConcurrency, len(result)) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for index := range indices {
				value, ok := cache.lookup(ctx, result[index].Kind, result[index].Identity)
				if !ok {
					continue
				}
				if value.displayName != "" {
					result[index].DisplayName = value.displayName
				}
				result[index].Description = copyText(value.description)
				result[index].Homepage = copyText(value.homepage)
				result[index].AvailableVersion = copyText(value.availableVersion)
				if value.popularity != nil {
					popularity := *value.popularity
					result[index].GlobalPopularity = &popularity
				}
			}
		}()
	}
	for index := range result {
		select {
		case indices <- index:
		case <-ctx.Done():
			close(indices)
			workers.Wait()
			return result
		}
	}
	close(indices)
	workers.Wait()
	return result
}

func (cache *homebrewEnrichmentCache) lookup(ctx context.Context, kind, identity string) (homebrewEnrichment, bool) {
	if _, ok := homebrewToken(kind, identity); !ok {
		return homebrewEnrichment{}, false
	}
	key := browserCatalogueKey(kind, identity)
	now := cache.now()
	cache.mu.Lock()
	cached, ok := cache.entries[key]
	unavailableUntil := cache.unavailableUntil
	cache.mu.Unlock()
	if ok && now.Before(cached.expiresAt) {
		return cached.value, !cached.missing
	}
	if now.Before(unavailableUntil) {
		return cached.value, ok && !cached.missing
	}
	value, err := cache.fetch(ctx, kind, identity)
	if err != nil {
		stale, haveStale := cached.value, ok && !cached.missing
		switch {
		case errors.Is(err, errHomebrewEnrichmentMissing) || errors.Is(err, ErrInvalidRequest):
			// The entry is unknown, not the upstream unhealthy: remember it and
			// leave the breaker alone so other entries keep their metadata.
			cache.store(key, cachedHomebrewEnrichment{missing: true, expiresAt: now.Add(cache.ttl)}, now)
			return homebrewEnrichment{}, false
		case errors.Is(ctx.Err(), context.Canceled):
			// The caller went away; that says nothing about the upstream.
			return stale, haveStale
		}
		// Transport error, 5xx, 429, decode failure or the overall budget
		// expiring (context.DeadlineExceeded): open the breaker.
		cache.mu.Lock()
		cache.unavailableUntil = now.Add(homebrewEnrichmentRetryDelay)
		cache.mu.Unlock()
		return stale, haveStale
	}
	cache.store(key, cachedHomebrewEnrichment{value: value, expiresAt: now.Add(cache.ttl)}, now)
	return value, true
}

// store adds an entry, dropping expired ones first, and skips the add when the
// cache is full of live entries.
func (cache *homebrewEnrichmentCache) store(key string, entry cachedHomebrewEnrichment, now time.Time) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	for key, existing := range cache.entries {
		if !existing.expiresAt.After(now) {
			delete(cache.entries, key)
		}
	}
	if _, exists := cache.entries[key]; !exists && len(cache.entries) >= maxEnrichmentCacheEntries {
		return
	}
	cache.entries[key] = entry
}

func (cache *homebrewEnrichmentCache) fetch(ctx context.Context, kind, identity string) (homebrewEnrichment, error) {
	if kind != "formula" && kind != "cask" {
		return homebrewEnrichment{}, ErrInvalidRequest
	}
	token, ok := homebrewToken(kind, identity)
	if !ok {
		return homebrewEnrichment{}, ErrInvalidRequest
	}
	requestURL := fmt.Sprintf("%s/%s/%s.json", cache.baseURL, kind, url.PathEscape(token))
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return homebrewEnrichment{}, err
	}
	request.Header.Set("Accept", "application/json")
	response, err := cache.client.Do(request)
	if err != nil {
		return homebrewEnrichment{}, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusNotFound {
		return homebrewEnrichment{}, errHomebrewEnrichmentMissing
	}
	if response.StatusCode != http.StatusOK {
		return homebrewEnrichment{}, fmt.Errorf("homebrew enrichment response: %s", response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxEnrichmentResponseBytes+1))
	if err != nil {
		return homebrewEnrichment{}, err
	}
	if len(body) > maxEnrichmentResponseBytes {
		return homebrewEnrichment{}, errors.New("homebrew enrichment response too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if kind == "formula" {
		var payload homebrewFormulaResponse
		if err := decoder.Decode(&payload); err != nil {
			return homebrewEnrichment{}, err
		}
		if payload.Name == "" {
			return homebrewEnrichment{}, errors.New("homebrew formula enrichment has no name")
		}
		return homebrewEnrichment{
			displayName: payload.Name, description: cleanText(payload.Description), homepage: cleanHomepage(payload.Homepage), availableVersion: cleanText(payload.Versions.Stable),
			popularity: popularityFromAnalytics(GlobalPopularityFormulaInstallOnRequest, payload.Analytics.InstallOnRequest, token),
		}, nil
	}
	var payload homebrewCaskResponse
	if err := decoder.Decode(&payload); err != nil {
		return homebrewEnrichment{}, err
	}
	if payload.Token == "" {
		return homebrewEnrichment{}, errors.New("homebrew cask enrichment has no token")
	}
	return homebrewEnrichment{
		displayName: firstNonEmpty(payload.Names, payload.Token), description: cleanText(payload.Description), homepage: cleanHomepage(payload.Homepage), availableVersion: cleanText(payload.Version),
		popularity: popularityFromAnalytics(GlobalPopularityCaskInstall, payload.Analytics.Install, token),
	}, nil
}

func homebrewToken(kind, identity string) (string, bool) {
	if kind != "formula" && kind != "cask" {
		return "", false
	}
	parts := strings.Split(identity, "/")
	if len(parts) != 1 {
		tap := "core"
		if kind == "cask" {
			tap = "cask"
		}
		if len(parts) != 3 || parts[0] != "homebrew" || parts[1] != tap {
			return "", false
		}
	}
	token := parts[len(parts)-1]
	return token, token != "" && token != "." && token != ".."
}

func cleanHomepage(value *string) *string {
	value = cleanText(value)
	if value == nil {
		return nil
	}
	parsed, err := url.Parse(*value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil
	}
	return value
}

func popularityFromAnalytics(metric GlobalPopularityMetric, analytics map[string]map[string]int64, token string) *GlobalPopularity {
	window, ok := analytics["30d"]
	if !ok {
		return nil
	}
	count, ok := window[token]
	if !ok || count < 0 {
		return nil
	}
	return &GlobalPopularity{Metric: metric, WindowDays: 30, Installs30Days: count}
}

func cleanText(value *string) *string {
	if value == nil || strings.TrimSpace(*value) == "" {
		return nil
	}
	clean := strings.TrimSpace(*value)
	return &clean
}

func firstNonEmpty(values []string, fallback string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return fallback
}
