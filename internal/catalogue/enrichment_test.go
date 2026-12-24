package catalogue

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestHomebrewEnrichmentFetchesFormulaAndCaskMetadataAndPopularity(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/formula/gh.json":
			_, _ = w.Write([]byte(`{"name":"gh","desc":"Command-line tool","homepage":"https://example.test/gh","versions":{"stable":"2.0"},"analytics":{"install_on_request":{"30d":{"gh":321}}}}`))
		case "/cask/temurin.json":
			_, _ = w.Write([]byte(`{"token":"temurin","name":["Temurin JDK"],"desc":"Java development kit","homepage":"https://example.test/temurin","version":"26","analytics":{"install":{"30d":{"temurin":42}}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	cache := newHomebrewEnrichmentCache(server.Client(), server.URL, 10*time.Minute, func() time.Time {
		return time.Date(2026, 8, 30, 12, 0, 0, 0, time.UTC)
	})
	entries := []Entry{
		{Kind: "formula", Identity: "homebrew/core/gh", DisplayName: "homebrew/core/gh"},
		{Kind: "cask", Identity: "homebrew/cask/temurin", DisplayName: "homebrew/cask/temurin"},
	}

	got := cache.enrich(context.Background(), entries)
	if got[0].DisplayName != "gh" || textValue(got[0].Description) != "Command-line tool" || textValue(got[0].Homepage) != "https://example.test/gh" || textValue(got[0].AvailableVersion) != "2.0" {
		t.Fatalf("formula metadata = %#v", got[0])
	}
	if got[0].GlobalPopularity == nil || got[0].GlobalPopularity.Installs30Days != 321 || got[0].GlobalPopularity.Metric != GlobalPopularityFormulaInstallOnRequest {
		t.Fatalf("formula popularity = %#v", got[0].GlobalPopularity)
	}
	if got[1].DisplayName != "Temurin JDK" || got[1].GlobalPopularity == nil || got[1].GlobalPopularity.Installs30Days != 42 || got[1].GlobalPopularity.Metric != GlobalPopularityCaskInstall {
		t.Fatalf("cask enrichment = %#v", got[1])
	}
	if got[0].GlobalPopularity.WindowDays != 30 || got[1].GlobalPopularity.WindowDays != 30 {
		t.Fatalf("popularity windows = %#v %#v", got[0].GlobalPopularity, got[1].GlobalPopularity)
	}
}

func TestHomebrewEnrichmentCachesForDocumentedCadence(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	now := time.Date(2026, 8, 30, 12, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{"name":"gh","desc":"First","versions":{"stable":"2.0"},"analytics":{"install_on_request":{"30d":{"gh":1}}}}`))
	}))
	t.Cleanup(server.Close)
	cache := newHomebrewEnrichmentCache(server.Client(), server.URL, 10*time.Minute, func() time.Time { return now })
	entry := []Entry{{Kind: "formula", Identity: "homebrew/core/gh", DisplayName: "gh"}}

	_ = cache.enrich(context.Background(), entry)
	_ = cache.enrich(context.Background(), entry)
	if got := requests.Load(); got != 1 {
		t.Fatalf("requests inside cadence = %d, want 1", got)
	}
	now = now.Add(10*time.Minute + time.Second)
	_ = cache.enrich(context.Background(), entry)
	if got := requests.Load(); got != 2 {
		t.Fatalf("requests after cadence = %d, want 2", got)
	}
}

func TestHomebrewEnrichmentFailurePreservesCatalogueEntry(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)
	cache := newHomebrewEnrichmentCache(server.Client(), server.URL, 10*time.Minute, time.Now)
	want := Entry{Kind: "formula", Identity: "homebrew/core/tool", DisplayName: "tool", Required: true}

	got := cache.enrich(context.Background(), []Entry{want})
	if len(got) != 1 || got[0] != want {
		t.Fatalf("failed enrichment = %#v, want %#v", got, want)
	}
	_ = cache.enrich(context.Background(), []Entry{want})
	if got := requests.Load(); got != 1 {
		t.Fatalf("requests during upstream retry delay = %d, want 1", got)
	}
}

func TestHomebrewEnrichmentMissingEntryDoesNotDisableOtherEntries(t *testing.T) {
	t.Parallel()
	var missingRequests, presentRequests atomic.Int32
	now := time.Date(2026, 8, 30, 12, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/formula/unknown.json":
			missingRequests.Add(1)
			http.NotFound(w, r)
		case "/formula/gh.json":
			presentRequests.Add(1)
			_, _ = w.Write([]byte(`{"name":"gh","desc":"Command-line tool","versions":{"stable":"2.0"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	cache := newHomebrewEnrichmentCache(server.Client(), server.URL, 10*time.Minute, func() time.Time { return now })
	missing := Entry{Kind: "formula", Identity: "homebrew/core/unknown", DisplayName: "unknown"}
	present := Entry{Kind: "formula", Identity: "homebrew/core/gh", DisplayName: "gh-old"}

	if got := cache.enrich(context.Background(), []Entry{missing})[0]; got != missing {
		t.Fatalf("missing entry changed: %#v", got)
	}
	if got := cache.enrich(context.Background(), []Entry{present})[0]; got.DisplayName != "gh" || textValue(got.Description) != "Command-line tool" {
		t.Fatalf("present entry after a 404 for another = %#v", got)
	}
	_ = cache.enrich(context.Background(), []Entry{missing})
	_ = cache.enrich(context.Background(), []Entry{missing})
	if got := missingRequests.Load(); got != 1 {
		t.Fatalf("requests for the missing entry inside its ttl = %d, want 1", got)
	}
	now = now.Add(10*time.Minute + time.Second)
	_ = cache.enrich(context.Background(), []Entry{missing})
	if got := missingRequests.Load(); got != 2 {
		t.Fatalf("requests for the missing entry after its ttl = %d, want 2", got)
	}
	if got := cache.enrich(context.Background(), []Entry{present})[0]; got.DisplayName != "gh" {
		t.Fatalf("present entry after the missing entry expired = %#v", got)
	}
}

func TestHomebrewEnrichmentCancelledRequestDoesNotOpenBreaker(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/formula/slow.json" {
			<-r.Context().Done()
			return
		}
		_, _ = w.Write([]byte(`{"name":"gh","desc":"Command-line tool"}`))
	}))
	t.Cleanup(server.Close)
	cache := newHomebrewEnrichmentCache(server.Client(), server.URL, 10*time.Minute, time.Now)
	slow := Entry{Kind: "formula", Identity: "slow", DisplayName: "slow"}
	present := Entry{Kind: "formula", Identity: "gh", DisplayName: "gh-old"}

	// A caller that abandons the request is context.Canceled, not a budget expiry.
	cancelled, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	time.AfterFunc(50*time.Millisecond, cancel)
	if got := cache.enrich(cancelled, []Entry{slow})[0]; got != slow {
		t.Fatalf("cancelled enrichment changed entry: %#v", got)
	}
	if got := cache.enrich(context.Background(), []Entry{present})[0]; got.DisplayName != "gh" {
		t.Fatalf("entry after a cancelled caller = %#v, want enriched", got)
	}
}

func TestHomebrewEnrichmentBudgetExpiryOpensBreaker(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// Let the real request deadline expire in virtual time. A loopback
		// dial can consume the whole budget before a handler sees the request.
		var requests atomic.Int32
		client := &http.Client{Transport: enrichmentTelemetryEdge(func(r *http.Request) (*http.Response, error) {
			requests.Add(1)
			if r.URL.Path != "/formula/hung.json" {
				t.Errorf("unexpected upstream request %s", r.URL.Path)
			}
			<-r.Context().Done()
			if r.Context().Err() != context.DeadlineExceeded {
				t.Errorf("request ended with %v, want deadline exceeded", r.Context().Err())
			}
			return nil, r.Context().Err()
		})}
		cache := newHomebrewEnrichmentCache(client, "https://example.test", 10*time.Minute, time.Now)
		cache.budget = 50 * time.Millisecond
		start := time.Now()
		_ = cache.enrich(t.Context(), []Entry{{Kind: "formula", Identity: "hung", DisplayName: "hung"}})
		if elapsed := time.Since(start); elapsed != cache.budget {
			t.Fatalf("elapsed = %s, want %s", elapsed, cache.budget)
		}
		_ = cache.enrich(t.Context(), []Entry{{Kind: "formula", Identity: "other", DisplayName: "other"}})
		if got := requests.Load(); got != 1 {
			t.Fatalf("requests after a budget expiry = %d, want 1 (breaker open)", got)
		}
	})
}

func TestHomebrewEnrichmentServerErrorKeepsStaleValueAndOpensBreaker(t *testing.T) {
	t.Parallel()
	var fail atomic.Bool
	var requests atomic.Int32
	now := time.Date(2026, 8, 30, 12, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		if fail.Load() {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"name":"gh","desc":"First"}`))
	}))
	t.Cleanup(server.Close)
	cache := newHomebrewEnrichmentCache(server.Client(), server.URL, 10*time.Minute, func() time.Time { return now })
	entry := []Entry{{Kind: "formula", Identity: "gh", DisplayName: "gh"}}
	_ = cache.enrich(context.Background(), entry)
	fail.Store(true)
	now = now.Add(10*time.Minute + time.Second)
	if got := cache.enrich(context.Background(), entry)[0]; textValue(got.Description) != "First" {
		t.Fatalf("stale value during a 503 = %#v", got)
	}
	_ = cache.enrich(context.Background(), []Entry{{Kind: "formula", Identity: "other"}})
	if got := requests.Load(); got != 2 {
		t.Fatalf("requests = %d, want 2 (the 503 opened the breaker for the other entry)", got)
	}
}

func TestHomebrewEnrichmentDoesNotTurnMissingAnalyticsIntoZeroInstalls(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"name":"tool","desc":"Tool","versions":{"stable":"1.0"},"analytics":{}}`))
	}))
	t.Cleanup(server.Close)
	cache := newHomebrewEnrichmentCache(server.Client(), server.URL, 10*time.Minute, time.Now)

	got := cache.enrich(context.Background(), []Entry{{Kind: "formula", Identity: "homebrew/core/tool", DisplayName: "tool"}})
	if got[0].GlobalPopularity != nil {
		t.Fatalf("missing analytics popularity = %#v, want nil", got[0].GlobalPopularity)
	}
}

func TestHomebrewEnrichmentHasOneOverallRequestBudget(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	cache := newHomebrewEnrichmentCache(server.Client(), server.URL, 10*time.Minute, time.Now)
	cache.budget = 50 * time.Millisecond
	entries := make([]Entry, 32)
	for index := range entries {
		entries[index] = Entry{Kind: "formula", Identity: "homebrew/core/tool", DisplayName: "tool", Required: true}
	}

	started := time.Now()
	got := cache.enrich(context.Background(), entries)
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("enrichment elapsed = %s, want one bounded operation", elapsed)
	}
	if len(got) != len(entries) {
		t.Fatalf("enrichment entries = %d, want %d", len(got), len(entries))
	}
	for index := range got {
		if got[index] != entries[index] {
			t.Fatalf("timed-out enrichment[%d] = %#v, want %#v", index, got[index], entries[index])
		}
	}
}

func TestHomebrewEnrichmentSkipsThirdPartyTaps(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { requests.Add(1); _, _ = w.Write([]byte(`{"name":"gh"}`)) }))
	defer server.Close()
	cache := newHomebrewEnrichmentCache(server.Client(), server.URL, time.Minute, time.Now)
	for _, identity := range []string{"example/tap/gh", "homebrew/cask/gh", "homebrew/core/", "homebrew/core/..", "homebrew/core/gh/extra"} {
		entry := Entry{Kind: "formula", Identity: identity, DisplayName: identity}
		if got := cache.enrich(context.Background(), []Entry{entry})[0]; got != entry {
			t.Errorf("unsupported identity %q changed: %#v", identity, got)
		}
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("unsupported identities made %d requests", got)
	}
	for _, identity := range []string{"gh", "homebrew/core/gh"} {
		got := cache.enrich(context.Background(), []Entry{{Kind: "formula", Identity: identity, DisplayName: identity}})[0]
		if got.DisplayName != "gh" {
			t.Errorf("%s not enriched: %#v", identity, got)
		}
	}
	if got := requests.Load(); got != 2 {
		t.Errorf("official requests = %d, want 2", got)
	}
}

func TestHomebrewEnrichmentRefusesOversizedResponse(t *testing.T) {
	for _, size := range []int{1 << 20, (1 << 20) + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			body := `{"name":"enriched"}` + strings.Repeat(" ", size-len(`{"name":"enriched"}`))
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
			defer server.Close()
			cache := newHomebrewEnrichmentCache(server.Client(), server.URL, time.Minute, time.Now)
			entry := Entry{Kind: "formula", Identity: "tool", DisplayName: "tool"}
			got := cache.enrich(context.Background(), []Entry{entry})[0]
			if size == 1<<20 && got.DisplayName != "enriched" {
				t.Fatalf("boundary rejected: %#v", got)
			}
			if size > 1<<20 && got != entry {
				t.Fatalf("oversize accepted: %#v", got)
			}
		})
	}
}

func TestHomebrewEnrichmentRefusesRedirects(t *testing.T) {
	var reached atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		_, _ = w.Write([]byte(`{"name":"redirected"}`))
	}))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) }))
	defer server.Close()
	client := server.Client()
	cache := newHomebrewEnrichmentCache(client, server.URL, time.Minute, time.Now)
	entry := Entry{Kind: "formula", Identity: "tool", DisplayName: "tool"}
	if got := cache.enrich(context.Background(), []Entry{entry})[0]; got != entry {
		t.Errorf("redirect changed entry: %#v", got)
	}
	if reached.Load() != 0 {
		t.Error("redirect target reached")
	}
	if client.CheckRedirect != nil {
		t.Error("original client modified")
	}
}

func TestHomebrewEnrichmentDropsNonHTTPHomepage(t *testing.T) {
	for _, kind := range []string{"formula", "cask"} {
		for _, homepage := range []string{"javascript:alert(1)", "https:///missing", "https://example.test/path"} {
			t.Run(kind+homepage, func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					name := `"tool"`
					if kind == "cask" {
						name = `["tool"]`
					}
					_, _ = fmt.Fprintf(w, `{"name":%s,"token":"tool","homepage":%q}`, name, homepage)
				}))
				defer server.Close()
				cache := newHomebrewEnrichmentCache(server.Client(), server.URL, time.Minute, time.Now)
				got := cache.enrich(context.Background(), []Entry{{Kind: kind, Identity: "tool"}})[0]
				if homepage == "https://example.test/path" {
					if textValue(got.Homepage) != homepage {
						t.Errorf("valid homepage = %v", got.Homepage)
					}
				} else if got.Homepage != nil {
					t.Errorf("invalid homepage = %q", *got.Homepage)
				}
			})
		}
	}
}

func TestHomebrewEnrichmentCacheIsBounded(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"name":"tool"}`)) }))
	defer server.Close()
	cache := newHomebrewEnrichmentCache(server.Client(), server.URL, time.Minute, func() time.Time { return now })
	for i := 0; i <= 4096; i++ {
		entry := Entry{Kind: "formula", Identity: fmt.Sprintf("tool-%d", i)}
		if got := cache.enrich(context.Background(), []Entry{entry})[0]; got.DisplayName != "tool" {
			t.Fatalf("lookup %d = %#v", i, got)
		}
	}
	if len(cache.entries) != 4096 {
		t.Fatalf("cache size = %d, want 4096", len(cache.entries))
	}
	now = now.Add(time.Minute)
	_ = cache.enrich(context.Background(), []Entry{{Kind: "formula", Identity: "fresh"}})
	if len(cache.entries) != 1 {
		t.Fatalf("cache size after expiry = %d, want 1", len(cache.entries))
	}
}

func textValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
