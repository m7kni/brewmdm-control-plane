package command

import (
	"errors"
	"testing"
	"time"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	firstOperationID  = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	secondOperationID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

func TestOperationTargetPageUsesExplicitAdministrativeLimit(t *testing.T) {
	t.Parallel()
	view := OperationView{Request: protocol.OperationRequestV1{OperationID: firstOperationID}, Targets: []TargetView{
		{EndpointID: "11111111-1111-4111-8111-111111111111", State: TargetQueued},
		{EndpointID: "22222222-2222-4222-8222-222222222222", State: TargetQueued},
		{EndpointID: "33333333-3333-4333-8333-333333333333", State: TargetQueued},
	}}
	if err := PageOperationTargets(&view, TargetListFilter{}, 2); err != nil {
		t.Fatalf("PageOperationTargets() error = %v", err)
	}
	if len(view.Targets) != 2 || view.NextTargetCursor == nil {
		t.Fatalf("pageOperationTargets() = %#v, want two targets with continuation", view)
	}
	next := *view.NextTargetCursor
	following := OperationView{Request: protocol.OperationRequestV1{OperationID: firstOperationID}, Targets: []TargetView{
		{EndpointID: "11111111-1111-4111-8111-111111111111", State: TargetQueued},
		{EndpointID: "22222222-2222-4222-8222-222222222222", State: TargetQueued},
		{EndpointID: "33333333-3333-4333-8333-333333333333", State: TargetQueued},
	}}
	if err := PageOperationTargets(&following, TargetListFilter{Cursor: next}, 2); err != nil {
		t.Fatalf("PageOperationTargets() continuation error = %v", err)
	}
	if len(following.Targets) != 1 || following.Targets[0].EndpointID != "33333333-3333-4333-8333-333333333333" || following.NextTargetCursor != nil {
		t.Fatalf("pageOperationTargets() continuation = %#v", following)
	}
}

func TestOperationTargetCursorRejectsCrossOperationReplay(t *testing.T) {
	t.Parallel()
	first := OperationView{Request: protocol.OperationRequestV1{OperationID: firstOperationID}, Targets: []TargetView{
		{EndpointID: "11111111-1111-4111-8111-111111111111"},
		{EndpointID: "22222222-2222-4222-8222-222222222222"},
	}}
	if err := PageOperationTargets(&first, TargetListFilter{}, 1); err != nil || first.NextTargetCursor == nil {
		t.Fatalf("PageOperationTargets() = (%#v, %v), want continuation", first, err)
	}
	second := OperationView{Request: protocol.OperationRequestV1{OperationID: secondOperationID}, Targets: []TargetView{
		{EndpointID: "11111111-1111-4111-8111-111111111111"},
		{EndpointID: "22222222-2222-4222-8222-222222222222"},
	}}
	if err := PageOperationTargets(&second, TargetListFilter{Cursor: *first.NextTargetCursor}, 1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cross-operation PageOperationTargets() error = %v, want invalid", err)
	}
}

func TestOperationTargetSearchFiltersEndpointAndBindsContinuation(t *testing.T) {
	t.Parallel()
	targets := []TargetView{
		{EndpointID: "11111111-1111-4111-8111-111111111111", State: TargetQueued},
		{EndpointID: "11111111-2222-4222-8222-222222222222", State: TargetQueued},
		{EndpointID: "33333333-3333-4333-8333-333333333333", State: TargetQueued},
	}
	first := OperationView{Request: protocol.OperationRequestV1{OperationID: firstOperationID}, Targets: targets}
	filter := TargetListFilter{Search: "11111111", Sort: OperationTargetListSortEndpointID, Direction: OperationSortAscending}
	if err := PageOperationTargets(&first, filter, 1); err != nil || len(first.Targets) != 1 || first.NextTargetCursor == nil {
		t.Fatalf("searched target page = %#v, %v", first, err)
	}
	continued := OperationView{Request: protocol.OperationRequestV1{OperationID: firstOperationID}, Targets: targets}
	filter.Cursor = *first.NextTargetCursor
	if err := PageOperationTargets(&continued, filter, 1); err != nil || len(continued.Targets) != 1 || continued.Targets[0].EndpointID != "11111111-2222-4222-8222-222222222222" {
		t.Fatalf("searched continuation = %#v, %v", continued, err)
	}
	filter.Search = "33333333"
	if err := PageOperationTargets(&OperationView{Request: protocol.OperationRequestV1{OperationID: firstOperationID}, Targets: targets}, filter, 1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cross-search continuation error = %v, want invalid", err)
	}
}

func TestMutableOperationSortCoordinatesAreRejected(t *testing.T) {
	t.Parallel()
	for _, filter := range []ListFilter{
		{Sort: OperationListSort("state"), Direction: OperationSortAscending},
	} {
		if _, err := normalizeOperationListQuery(filter); !errors.Is(err, ErrInvalid) {
			t.Fatalf("normalizeOperationListQuery(%#v) error = %v, want invalid", filter, err)
		}
	}
	for _, filter := range []TargetListFilter{
		{Sort: OperationTargetListSort("state"), Direction: OperationSortAscending},
		{Sort: OperationTargetListSort("attemptCount"), Direction: OperationSortDescending},
	} {
		if _, err := normalizeTargetListQuery(filter); !errors.Is(err, ErrInvalid) {
			t.Fatalf("normalizeTargetListQuery(%#v) error = %v, want invalid", filter, err)
		}
	}
}

func TestOperationTargetPageRejectsMissingLimit(t *testing.T) {
	t.Parallel()
	if err := PageOperationTargets(&OperationView{}, TargetListFilter{}, 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("PageOperationTargets() missing limit error = %v, want invalid", err)
	}
}

func TestOperationTargetCursorRemainsCompleteAcrossMutableTargetUpdates(t *testing.T) {
	t.Parallel()
	for _, direction := range []OperationSortDirection{OperationSortAscending, OperationSortDescending} {
		t.Run(string(direction), func(t *testing.T) {
			operationID := firstOperationID
			targets := []TargetView{
				{EndpointID: "11111111-1111-4111-8111-111111111111", State: TargetQueued, AttemptCount: 0},
				{EndpointID: "22222222-2222-4222-8222-222222222222", State: TargetOffered, AttemptCount: 1},
				{EndpointID: "33333333-3333-4333-8333-333333333333", State: TargetRunning, AttemptCount: 2},
				{EndpointID: "44444444-4444-4444-8444-444444444444", State: TargetFailed, AttemptCount: 3},
			}
			filter := TargetListFilter{Sort: OperationTargetListSortEndpointID, Direction: direction}
			first := OperationView{Request: protocol.OperationRequestV1{OperationID: operationID}, Targets: append([]TargetView(nil), targets...)}
			if err := PageOperationTargets(&first, filter, 2); err != nil || first.NextTargetCursor == nil {
				t.Fatalf("first PageOperationTargets() = (%#v, %v), want continuation", first, err)
			}
			got := []string{first.Targets[0].EndpointID, first.Targets[1].EndpointID}
			for index := range targets {
				targets[index].State = TargetSucceeded
				targets[index].AttemptCount += 100
			}
			filter.Cursor = *first.NextTargetCursor
			second := OperationView{Request: protocol.OperationRequestV1{OperationID: operationID}, Targets: targets}
			if err := PageOperationTargets(&second, filter, 2); err != nil {
				t.Fatalf("continued PageOperationTargets() error = %v", err)
			}
			for _, target := range second.Targets {
				got = append(got, target.EndpointID)
			}
			want := []string{
				"11111111-1111-4111-8111-111111111111",
				"22222222-2222-4222-8222-222222222222",
				"33333333-3333-4333-8333-333333333333",
				"44444444-4444-4444-8444-444444444444",
			}
			if direction == OperationSortDescending {
				want[0], want[3] = want[3], want[0]
				want[1], want[2] = want[2], want[1]
			}
			if len(got) != len(want) {
				t.Fatalf("target IDs = %v, want %v", got, want)
			}
			for index := range want {
				if got[index] != want[index] {
					t.Fatalf("target IDs = %v, want %v", got, want)
				}
			}
		})
	}
}

func TestOperationListCursorBindsNormalizedFullQuery(t *testing.T) {
	t.Parallel()
	from := time.Date(2026, time.August, 8, 9, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)
	query, err := normalizeOperationListQuery(ListFilter{
		Search: "homebrew/core/tree", State: "active", EndpointID: "11111111-1111-4111-8111-111111111111",
		From: &from, To: &to, Sort: OperationListSortPackageIdentity, Direction: OperationSortAscending,
	})
	if err != nil {
		t.Fatalf("normalizeOperationListQuery() error = %v", err)
	}
	cursor, err := encodeOperationListCursor(operationListCursor{Query: query, Value: "homebrew/core/tree", CreatedAt: from.Format(time.RFC3339Nano), OperationID: "22222222-2222-4222-8222-222222222222"})
	if err != nil {
		t.Fatalf("encodeOperationListCursor() error = %v", err)
	}
	if _, err := parseOperationListCursor(cursor, query); err != nil {
		t.Fatalf("parseOperationListCursor() error = %v", err)
	}
	changed := query
	changed.Search = "homebrew/core/jq"
	if _, err := parseOperationListCursor(cursor, changed); !errors.Is(err, ErrInvalid) {
		t.Fatalf("parseOperationListCursor() with changed query error = %v, want invalid", err)
	}
}

func TestOperationListQueryRequiresPairedClosedSort(t *testing.T) {
	t.Parallel()
	for _, filter := range []ListFilter{
		{Sort: OperationListSortCreatedAt},
		{Direction: OperationSortAscending},
		{Sort: "created_at", Direction: OperationSortAscending},
		{Sort: OperationListSortCreatedAt, Direction: "descending"},
	} {
		if _, err := normalizeOperationListQuery(filter); !errors.Is(err, ErrInvalid) {
			t.Fatalf("normalizeOperationListQuery(%#v) error = %v, want invalid", filter, err)
		}
	}
}

func TestOperationListFilterBuildsClosedServerQueryFilter(t *testing.T) {
	t.Parallel()
	from := time.Date(2026, time.August, 7, 9, 0, 0, 0, time.UTC)
	to := from.Add(time.Hour)
	filter, err := operationListFilter(ListFilter{
		State: "active", EndpointID: "11111111-1111-4111-8111-111111111111",
		From: &from, To: &to, Search: "homebrew/core/sl",
	})
	if err != nil {
		t.Fatalf("operationListFilter() error = %v", err)
	}
	if !filter.endpointID.Valid || !filter.from.Valid || !filter.to.Valid || !filter.from.Time.Equal(from) || !filter.to.Time.Equal(to) ||
		!filter.search.Valid || filter.search.String != "homebrew/core/sl" || !filter.state.Valid || filter.state.String != "active" {
		t.Fatalf("operationListFilter() = %#v", filter)
	}
}

func TestOperationListFilterRejectsInvalidClosedStateAndBounds(t *testing.T) {
	t.Parallel()
	from := time.Date(2026, time.August, 7, 9, 0, 0, 0, time.UTC)
	to := from
	for _, input := range []ListFilter{
		{State: "running"},
		{EndpointID: "not-a-uuid"},
		{From: &from, To: &to},
		{Search: "\x00"},
	} {
		if _, err := operationListFilter(input); !errors.Is(err, ErrInvalid) {
			t.Fatalf("operationListFilter(%#v) error = %v, want invalid", input, err)
		}
	}
}
