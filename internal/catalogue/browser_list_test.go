package catalogue

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestBrowserRequestListQueryDefaultsAndCursorAreCanonical(t *testing.T) {
	query, err := NormalizeBrowserRequestListQuery(BrowserRequestListQuery{})
	if err != nil || query.Sort != BrowserRequestSortCreatedAt || query.Direction != BrowserSortDescending {
		t.Fatalf("default query = %#v, %v", query, err)
	}
	request := Request{ID: "11111111-1111-4111-8111-111111111111", Identity: "homebrew/core/example", State: RequestPending, CreatedAt: time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)}
	cursor, err := nextBrowserRequestCursor(query, request)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseBrowserRequestCursor(BrowserRequestListQuery{Sort: query.Sort, Direction: query.Direction, Cursor: cursor})
	if err != nil || parsed.ID != request.ID || parsed.CreatedAt != "2026-08-08T12:00:00Z" {
		t.Fatalf("cursor = %#v, %v", parsed, err)
	}
	if _, err := parseBrowserRequestCursor(BrowserRequestListQuery{Sort: query.Sort, Direction: query.Direction, Search: "other", Cursor: cursor}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("query mismatch = %v, want invalid request", err)
	}
}

func TestBrowserRequestListQueryRejectsUnknownGrammar(t *testing.T) {
	if _, err := NormalizeBrowserRequestListQuery(BrowserRequestListQuery{CreatorKind: "unknown"}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("unknown creator kind = %v", err)
	}
	if _, err := NormalizeBrowserCatalogueListQuery(BrowserCatalogueListQuery{Sort: "unknown"}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("unknown catalogue sort = %v", err)
	}
}

func TestBrowserRequestCursorBoundsAndBindsNearLimitSearch(t *testing.T) {
	query, err := NormalizeBrowserRequestListQuery(BrowserRequestListQuery{Search: strings.Repeat("a", 4096), Sort: BrowserRequestSortIdentity})
	if err != nil {
		t.Fatal(err)
	}
	cursor, err := nextBrowserRequestCursor(query, Request{ID: "11111111-1111-4111-8111-111111111111", Identity: "homebrew/core/example"})
	if err != nil {
		t.Fatal(err)
	}
	if got := len(cursor); got > 4096 {
		t.Fatalf("cursor length = %d, want <= 4096", got)
	}
	if _, err := parseBrowserRequestCursor(BrowserRequestListQuery{Search: query.Search, Sort: query.Sort, Direction: query.Direction, Cursor: cursor}); err != nil {
		t.Fatalf("continuation cursor = %v", err)
	}
	if _, err := parseBrowserRequestCursor(BrowserRequestListQuery{Search: strings.Repeat("b", 4096), Sort: query.Sort, Direction: query.Direction, Cursor: cursor}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("cross-query replay = %v, want invalid request", err)
	}
}

func TestBrowserRequestListQueryRejectsNULSearch(t *testing.T) {
	if _, err := NormalizeBrowserRequestListQuery(BrowserRequestListQuery{Search: "before\x00after"}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("NUL search = %v, want invalid request", err)
	}
}

func TestBrowserRequestCursorRejectsLegacyRawQuery(t *testing.T) {
	legacy := base64.RawURLEncoding.EncodeToString([]byte(`{"search":"legacy","sort":"identity","direction":"asc","value":"homebrew/core/example","id":"11111111-1111-4111-8111-111111111111"}`))
	if _, err := parseBrowserRequestCursor(BrowserRequestListQuery{Search: "legacy", Sort: BrowserRequestSortIdentity, Direction: BrowserSortAscending, Cursor: legacy}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("legacy raw-query cursor = %v, want invalid request", err)
	}
}

func TestBrowserRequestListRejectsMutableStateSort(t *testing.T) {
	if _, err := NormalizeBrowserRequestListQuery(BrowserRequestListQuery{Sort: "state", Direction: BrowserSortAscending}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("mutable state sort error = %v, want invalid request", err)
	}
}
