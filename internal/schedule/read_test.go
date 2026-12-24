package schedule

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestBoundListPageRefusesNonProgressingEmptyCursor(t *testing.T) {
	item := ScheduleSummary{
		ID:              "6b1af471-6f2b-43cf-a6b6-d00c52692558",
		CreatorUserID:   "3129dc05-923d-43ef-b89e-1e204ed7dcb9",
		Operation:       "install",
		PackageKind:     "formula",
		PackageIdentity: "homebrew/core/tree",
		TargetCount:     1,
		NotBefore:       time.Date(2026, time.August, 8, 20, 0, 0, 0, time.UTC),
		NotAfter:        time.Date(2026, time.August, 8, 21, 0, 0, 0, time.UTC),
		State:           "pending",
		CreatedAt:       time.Date(2026, time.August, 8, 19, 0, 0, 0, time.UTC),
	}
	encoded, err := json.Marshal(Page{Items: []ScheduleSummary{item}})
	if err != nil {
		t.Fatalf("encode single-item page: %v", err)
	}
	service := &Service{limits: Limits{PageItems: 8, CursorUTF8Bytes: 1024, ResponseBytes: uint64(len(encoded) - 1)}} // #nosec G115 -- the encoded nonempty fixture has positive length.
	page := Page{Items: []ScheduleSummary{item}}
	if err := service.boundListPage(&page, "", "", ListSortCreatedAt, SortDescending); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("boundListPage() error = %v, want unavailable", err)
	}
}

func TestBoundListPageChecksEmptyResponseBudget(t *testing.T) {
	empty := Page{Items: []ScheduleSummary{}}
	encoded, err := json.Marshal(empty)
	if err != nil {
		t.Fatalf("encode empty page: %v", err)
	}
	for _, test := range []struct {
		name    string
		budget  uint64
		wantErr bool
	}{
		{name: "exact", budget: uint64(len(encoded))},                        // #nosec G115 -- encoded length is nonnegative.
		{name: "too-small", budget: uint64(len(encoded) - 1), wantErr: true}, // #nosec G115 -- the encoded nonempty fixture has positive length.
	} {
		t.Run(test.name, func(t *testing.T) {
			service := &Service{limits: Limits{PageItems: 8, CursorUTF8Bytes: 1024, ResponseBytes: test.budget}}
			page := Page{Items: []ScheduleSummary{}}
			err := service.boundListPage(&page, "", "", ListSortCreatedAt, SortDescending)
			if test.wantErr && !errors.Is(err, ErrUnavailable) {
				t.Fatalf("boundListPage() error = %v, want unavailable", err)
			}
			if !test.wantErr && err != nil {
				t.Fatalf("boundListPage() error = %v", err)
			}
		})
	}
}
