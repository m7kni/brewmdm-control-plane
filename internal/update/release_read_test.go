package update

import (
	"errors"
	"testing"
	"time"
)

func TestReleaseQueryDefaultsAndBindsCursorToNormalizedControls(t *testing.T) {
	t.Parallel()
	query, cursor, err := normalizeReleaseQuery(ReleaseQuery{Search: " 1.2 ", State: ReleaseStateActive})
	if err != nil {
		t.Fatal(err)
	}
	if cursor != nil || query.Search != "1.2" || query.Sort != ReleaseSortCreatedAt || query.Direction != SortDescending {
		t.Fatalf("normalized query = %#v cursor=%#v", query, cursor)
	}

	boundary := ReleaseSummary{ID: "11111111-1111-4111-8111-111111111111", CreatedAt: time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC)}
	snapshot := ReleaseSummary{ID: "22222222-2222-4222-8222-222222222222", CreatedAt: time.Date(2026, 8, 8, 11, 0, 0, 0, time.UTC)}
	next := encodeReleaseCursor(nextReleaseCursor(query, boundary, snapshot))
	bound, coordinate, err := normalizeReleaseQuery(ReleaseQuery{
		Search: "1.2", State: ReleaseStateActive, Sort: ReleaseSortCreatedAt, Direction: SortDescending, Cursor: next,
	})
	if err != nil || coordinate == nil || coordinate.ID != boundary.ID || coordinate.SortValue != boundary.CreatedAt.Format(time.RFC3339Nano) || coordinate.SnapshotID != snapshot.ID || bound.Cursor != next {
		t.Fatalf("bound query = %#v cursor=%#v error=%v", bound, coordinate, err)
	}
	if _, _, err := normalizeReleaseQuery(ReleaseQuery{
		Search: "other", State: ReleaseStateActive, Sort: ReleaseSortCreatedAt, Direction: SortDescending, Cursor: next,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("cross-query cursor error = %v, want %v", err, ErrInvalidInput)
	}
}

func TestReleaseQueryRejectsMutableSortCoordinates(t *testing.T) {
	t.Parallel()
	for _, sort := range []ReleaseSort{"state", "failureRatio"} {
		query := ReleaseQuery{Sort: sort, Direction: SortAscending}
		if _, _, err := normalizeReleaseQuery(query); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("normalizeReleaseQuery(%#v) error = %v, want %v", query, err, ErrInvalidInput)
		}
	}
}

func TestReleaseQueryRejectsNoncanonicalCursorCoordinates(t *testing.T) {
	t.Parallel()
	query := ReleaseQuery{Sort: ReleaseSortCreatedAt, Direction: SortDescending}
	valid := releaseCursor{
		Query: query, ID: "11111111-1111-4111-8111-111111111111", SortValue: "2026-08-08T10:00:00Z",
		SnapshotCreatedAt: "2026-08-08T11:00:00Z", SnapshotID: "22222222-2222-4222-8222-222222222222",
	}
	for name, mutate := range map[string]func(*releaseCursor){
		"identity":      func(cursor *releaseCursor) { cursor.ID = "not-a-release-id" },
		"snapshot time": func(cursor *releaseCursor) { cursor.SnapshotCreatedAt = "2026-08-08T11:00:00+00:00" },
		"sort time":     func(cursor *releaseCursor) { cursor.SortValue = "2026-08-08T10:00:00+00:00" },
	} {
		t.Run(name, func(t *testing.T) {
			cursor := valid
			mutate(&cursor)
			encoded := encodeReleaseCursor(cursor)
			if _, _, err := normalizeReleaseQuery(ReleaseQuery{Sort: query.Sort, Direction: query.Direction, Cursor: encoded}); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("normalizeReleaseQuery(%#v) error = %v, want %v", cursor, err, ErrInvalidInput)
			}
		})
	}

	ratio := valid
	ratio.Query.Sort = ReleaseSort("failureRatio")
	ratio.SortValue = "05000"
	if _, _, err := normalizeReleaseQuery(ReleaseQuery{Sort: ratio.Query.Sort, Direction: ratio.Query.Direction, Cursor: encodeReleaseCursor(ratio)}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("noncanonical ratio error = %v, want %v", err, ErrInvalidInput)
	}
}

func TestReleaseCursorRemainsCompleteAcrossMutableReleaseUpdates(t *testing.T) {
	t.Parallel()
	items := []ReleaseSummary{
		{ID: "11111111-1111-4111-8111-111111111111", Version: "3.0.0", State: ReleaseStateHalted, CreatedAt: time.Date(2026, 8, 8, 11, 0, 0, 0, time.UTC), Rings: ReleaseRingBreakdown{Canary: ReleaseRingSummary{Counts: AssignmentCounts{Applied: 1, Failed: 3}}}},
		{ID: "22222222-2222-4222-8222-222222222222", Version: "1.0.0", State: ReleaseStateActive, CreatedAt: time.Date(2026, 8, 8, 10, 0, 0, 0, time.UTC), Rings: ReleaseRingBreakdown{Canary: ReleaseRingSummary{Counts: AssignmentCounts{Applied: 3, Failed: 1}}}},
		{ID: "33333333-3333-4333-8333-333333333333", Version: "2.0.0", State: ReleaseStateComplete, CreatedAt: time.Date(2026, 8, 8, 9, 0, 0, 0, time.UTC)},
	}
	snapshot := latestReleaseSnapshot(items)
	for _, key := range []ReleaseSort{ReleaseSortCreatedAt, ReleaseSortVersion} {
		for _, direction := range []SortDirection{SortAscending, SortDescending} {
			page := append([]ReleaseSummary(nil), items...)
			query := ReleaseQuery{Sort: key, Direction: direction}
			sortReleaseSummaries(page, query)
			want := []string{page[0].ID, page[1].ID, page[2].ID}
			cursor := nextReleaseCursor(query, page[0], snapshot)
			for index := range page {
				page[index].State = []ReleaseState{ReleaseStateComplete, ReleaseStateActive, ReleaseStateHalted}[index]
				page[index].Rings.Canary.Counts = AssignmentCounts{Applied: uint64(index + 10), Failed: uint64(30 - index)}
			}
			page = filterReleaseSnapshot(page, cursor)
			sortReleaseSummaries(page, query)
			remaining := releaseItemsAfterCursor(page, cursor, query)
			got := []string{want[0]}
			for _, item := range remaining {
				got = append(got, item.ID)
			}
			if len(got) != len(want) {
				t.Fatalf("sort=%s direction=%s IDs=%v, want %v", key, direction, got, want)
			}
			for index := range want {
				if got[index] != want[index] {
					t.Fatalf("sort=%s direction=%s IDs=%v, want %v", key, direction, got, want)
				}
			}
		}
	}
}

func TestReleaseQueryRejectsOpenEndedControls(t *testing.T) {
	t.Parallel()
	for _, query := range []ReleaseQuery{
		{Search: "   "},
		{State: "future"},
		{Sort: "unknown", Direction: SortAscending},
		{Sort: ReleaseSortVersion},
		{Direction: SortDescending},
		{Cursor: "not-canonical-base64"},
	} {
		if _, _, err := normalizeReleaseQuery(query); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("normalizeReleaseQuery(%#v) error = %v, want %v", query, err, ErrInvalidInput)
		}
	}
}
