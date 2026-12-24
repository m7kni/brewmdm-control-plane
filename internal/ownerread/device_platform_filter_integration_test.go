package ownerread

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A console picker for work the server refuses on Linux asks for Macs only, so
// a page never spends its rows on devices the picker cannot offer.
func TestDeviceListFiltersByPlatformAcrossPages(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	service := newOwnerReadTestService(t, harness, 1)
	now := time.Now().UTC().Truncate(time.Microsecond)
	first := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Studio one", "lab", now.Add(-3*time.Hour))
	runner := seedOwnerReadDeviceWithPlatform(ctx, t, harness, owner.UserID, "Studio runner", "lab", "linux", now.Add(-2*time.Hour))
	second := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Studio two", "lab", now.Add(-time.Hour))

	for _, test := range []struct {
		platform string
		want     []string
	}{{"macos", []string{first, second}}, {"linux", []string{runner}}} {
		query := ListQuery{Search: "studio", Sort: "createdAt", Direction: "asc", Filters: map[string]string{"platform": test.platform, "status": "active"}}
		for index, want := range test.want {
			page, err := service.ListDevicesQuery(ctx, owner, query)
			if err != nil {
				t.Fatalf("%s page %d: %v", test.platform, index, err)
			}
			if len(page.Items) != 1 || page.Items[0].ID != want {
				t.Fatalf("%s page %d = %+v, want %s", test.platform, index, page.Items, want)
			}
			if last := index == len(test.want)-1; (page.NextCursor == nil) != last {
				t.Fatalf("%s page %d next cursor = %v, last page = %t", test.platform, index, page.NextCursor, last)
			}
			if page.NextCursor != nil {
				query.Cursor = *page.NextCursor
			}
		}
	}
	if _, err := service.ListDevicesQuery(ctx, owner, ListQuery{Filters: map[string]string{"platform": "ios"}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unknown platform = %v, want invalid input", err)
	}
}
