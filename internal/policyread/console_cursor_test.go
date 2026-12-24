package policyread

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

func TestConsoleRevisionCursorKeepsNearLimitSearchBoundWithoutEmbeddingIt(t *testing.T) {
	const cursorLimit = 4096
	search := strings.Repeat("a", cursorLimit)
	activatedAt := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	page, err := pageConsoleRevisions([]PolicyRevision{
		{Policy: Policy{Revision: 2, ActivatedAt: &activatedAt}},
		{Policy: Policy{Revision: 1, ActivatedAt: &activatedAt}},
	}, RevisionQuery{Search: search, Sort: "revision", Direction: "desc"}, 1, uint64(math.MaxInt64-1))
	if err != nil || page.NextCursor == nil {
		t.Fatalf("first page = %#v, %v", page, err)
	}
	if len(*page.NextCursor) > cursorLimit {
		t.Fatalf("cursor bytes = %d, want <= %d", len(*page.NextCursor), cursorLimit)
	}
	if _, _, err := normalizeRevisionQuery(RevisionQuery{Cursor: *page.NextCursor, Search: search, Sort: "revision", Direction: "desc"}); err != nil {
		t.Fatalf("continuation error = %v", err)
	}
	if _, _, err := normalizeRevisionQuery(RevisionQuery{Cursor: *page.NextCursor, Search: strings.Repeat("b", cursorLimit), Sort: "revision", Direction: "desc"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("cross-query replay error = %v, want invalid input", err)
	}
}

func TestConsoleSearchRejectsNULBeforeDatabaseAccess(t *testing.T) {
	service := NewService(nil, 1, 1)
	_, err := service.ListRevisionsForConsole(t.Context(), auth.Session{}, RevisionQuery{Search: "policy\x00search"})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("NUL search error = %v, want invalid input", err)
	}
}

func TestConsoleRevisionCursorRejectsLegacyRawQueryFormat(t *testing.T) {
	legacy := base64URL(`{"formulaeAdmission":"","casksAdmission":"","search":"legacy","sort":"revision","direction":"desc","revision":1,"activatedAt":"2026-01-02T03:04:05Z"}`)
	if _, err := parseConsoleRevisionCursor(legacy); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("legacy revision cursor error = %v, want invalid input", err)
	}
}
