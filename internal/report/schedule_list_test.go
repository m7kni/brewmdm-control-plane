package report

import (
	"encoding/base64"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

func TestScheduleListCursorIsCanonicalAndBoundToItsQuery(t *testing.T) {
	maximum := testScheduleAdminLimits().CursorUTF8Bytes
	query, err := normalizeScheduleListQuery(ScheduleListInput{Search: "schedule", Type: SoftwareInventory, Sort: ScheduleSortCreatedAt, Direction: ScheduleSortDescending}, maximum)
	if err != nil {
		t.Fatal(err)
	}
	last := ScheduleView{ID: uuid.NewString(), CreatedAt: time.Date(2026, time.August, 8, 12, 0, 0, 0, time.UTC)}
	encoded, err := encodeScheduleListCursor(query, last)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseScheduleListCursor(encoded, maximum)
	if err != nil || parsed.ID != last.ID || parsed.SortValue != last.CreatedAt.Format(time.RFC3339Nano) {
		t.Fatalf("parseScheduleListCursor() = %#v, %v", parsed, err)
	}
	if _, _, err := (&ScheduleService{adminLimits: testScheduleAdminLimits()}).scheduleListQuery(ScheduleListInput{Search: "other", Type: SoftwareInventory, Sort: ScheduleSortCreatedAt, Direction: ScheduleSortDescending, Cursor: encoded}); err == nil {
		t.Fatal("cursor was accepted under a different search query")
	}
	if _, err := parseScheduleListCursor(encoded+"=", maximum); err == nil {
		t.Fatal("non-canonical base64 cursor was accepted")
	}
}

func TestScheduleListCursorBoundsAndBindsNearLimitSearch(t *testing.T) {
	maximum := testScheduleAdminLimits().CursorUTF8Bytes
	query, err := normalizeScheduleListQuery(ScheduleListInput{Search: strings.Repeat("a", int(maximum)), Sort: ScheduleSortCreatedAt}, maximum) // #nosec G115 -- fixture limit comes from validated admin limits.
	if err != nil {
		t.Fatal(err)
	}
	last := ScheduleView{ID: uuid.NewString(), CreatedAt: time.Date(2026, time.August, 8, 12, 0, 0, 0, time.UTC)}
	encoded, err := encodeScheduleListCursor(query, last)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(encoded); uint64(got) > maximum {
		t.Fatalf("cursor length = %d, want <= %d", got, maximum)
	}
	if _, _, err := (&ScheduleService{adminLimits: testScheduleAdminLimits()}).scheduleListQuery(ScheduleListInput{Search: query.Search, Sort: query.Sort, Direction: query.Direction, Cursor: encoded}); err != nil {
		t.Fatalf("continuation cursor = %v", err)
	}
	if _, _, err := (&ScheduleService{adminLimits: testScheduleAdminLimits()}).scheduleListQuery(ScheduleListInput{Search: strings.Repeat("b", int(maximum)), Sort: query.Sort, Direction: query.Direction, Cursor: encoded}); !errors.Is(err, ErrInvalidInput) { // #nosec G115 -- fixture limit comes from validated admin limits.
		t.Fatalf("cross-query replay = %v, want invalid input", err)
	}
}

func TestScheduleListQueryRejectsNULSearch(t *testing.T) {
	if _, err := normalizeScheduleListQuery(ScheduleListInput{Search: "before\x00after"}, testScheduleAdminLimits().CursorUTF8Bytes); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("NUL search = %v, want invalid input", err)
	}
}

func TestScheduleListCursorRejectsLegacyRawQuery(t *testing.T) {
	legacy := base64.RawURLEncoding.EncodeToString([]byte(`{"query":{"search":"legacy","type":"software-inventory","sort":"updatedAt","direction":"descending"},"sortValue":"2026-08-08T12:00:00Z","id":"11111111-1111-4111-8111-111111111111"}`))
	if _, err := parseScheduleListCursor(legacy, testScheduleAdminLimits().CursorUTF8Bytes); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("legacy raw-query cursor = %v, want invalid input", err)
	}
}

func TestScheduleListSearchEscapesPostgresPatternCharacters(t *testing.T) {
	if got, want := escapeScheduleListSearch(`a\\b%_`), `a\\\\b\%\_`; got != want {
		t.Fatalf("escapeScheduleListSearch() = %q, want %q", got, want)
	}
}

func TestScheduleListHTTPQueryRejectsDuplicateAndUnknownValues(t *testing.T) {
	request := httptest.NewRequest("GET", "/api/v1/report-schedules?search=schedule&type=software-inventory&sort=createdAt&direction=descending&cursor=next", nil)
	input, ok := scheduleListHTTPQuery(request)
	if !ok || input.Search != "schedule" || input.Type != SoftwareInventory || input.Sort != ScheduleSortCreatedAt || input.Direction != ScheduleSortDescending || input.Cursor != "next" {
		t.Fatalf("scheduleListHTTPQuery() = %#v, %v", input, ok)
	}
	for _, target := range []string{
		"/api/v1/report-schedules?search=one&search=two",
		"/api/v1/report-schedules?unknown=value",
	} {
		if _, ok := scheduleListHTTPQuery(httptest.NewRequest("GET", target, nil)); ok {
			t.Fatalf("scheduleListHTTPQuery(%q) accepted an invalid query", target)
		}
	}
}

func TestScheduleListRejectsMutableSortCoordinates(t *testing.T) {
	for _, sort := range []ScheduleSort{"nextDueAt", "updatedAt"} {
		if _, err := normalizeScheduleListQuery(ScheduleListInput{Sort: sort, Direction: ScheduleSortAscending}, testScheduleAdminLimits().CursorUTF8Bytes); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("mutable schedule sort %q error = %v, want invalid input", sort, err)
		}
	}
}

func testScheduleAdminLimits() adminapi.Limits {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		panic(err)
	}
	return limits
}
