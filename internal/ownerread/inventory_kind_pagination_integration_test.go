package ownerread

import (
	"context"
	"testing"
	"time"
)

func TestInventoryQueryPaginatesByKind(t *testing.T) {
	t.Parallel()
	harness := startOwnerReadSchema(t)
	ctx := context.Background()
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	deviceID := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Inventory Mac", "lab", time.Date(2026, time.January, 1, 1, 0, 0, 0, time.UTC))
	seedOwnerReadInventory(ctx, t, harness, deviceID)
	service := newOwnerReadTestService(t, harness, 1)

	for _, tc := range []struct {
		direction string
		tokens    []string
	}{
		{"asc", []string{"iterm2", "git", "zsh"}},
		{"desc", []string{"zsh", "git", "iterm2"}},
	} {
		t.Run(tc.direction, func(t *testing.T) {
			query := DepthQuery{Sort: "kind", Direction: tc.direction}
			for i, want := range tc.tokens {
				page, err := service.InventoryQuery(ctx, owner, deviceID, query)
				if err != nil {
					t.Fatalf("page %d: %v", i+1, err)
				}
				if len(page.Items) != 1 {
					t.Fatalf("page %d has %d packages, want one (%q)", i+1, len(page.Items), want)
				}
				if got := page.Items[0].Token; got != want {
					t.Fatalf("page %d package = %q, want %q", i+1, got, want)
				}
				if i == len(tc.tokens)-1 {
					if page.NextCursor != nil {
						t.Fatal("last page returned a continuation cursor")
					}
					break
				}
				if page.NextCursor == nil || *page.NextCursor == "" {
					t.Fatalf("page %d did not return a continuation cursor", i+1)
				}
				query.Cursor = *page.NextCursor
			}
		})
	}
}
