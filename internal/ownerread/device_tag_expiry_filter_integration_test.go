package ownerread

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// The device list answers a tag, a warranty window and a lease window from the
// operator details of each device, so it needs the metadata read authority,
// and a search term also matches a tag.
func TestDeviceListFiltersByTagAndExpiryWindow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, harness, "owner", "general", "active", false)
	fleetReader := seedOwnerReadCustomRole(ctx, t, harness, owner, authz.FleetRead)
	service := newOwnerReadTestService(t, harness, 10)
	now := time.Now().UTC().Truncate(time.Microsecond)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := harness.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	soon := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Soon", "lab", now.Add(-4*time.Hour))
	later := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Later", "lab", now.Add(-3*time.Hour))
	lapsed := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Lapsed", "lab", now.Add(-2*time.Hour))
	plain := seedOwnerReadDevice(ctx, t, harness, owner.UserID, "Plain", "lab", now.Add(-time.Hour))
	day := func(offset int) string { return now.AddDate(0, 0, offset).Format("2006-01-02") }
	insert := func(device string, tags []string, warranty, lease *string) {
		t.Helper()
		exec(`INSERT INTO device_details(device_id,tags,warranty_end,lease_end,updated_by_user_id,updated_at) VALUES($1,$2::text[],$3::date,$4::date,$5,$6)`,
			device, tags, warranty, lease, owner.UserID, now)
	}
	text := func(value string) *string { return &value }
	insert(soon, []string{"Loan-Pool", "finance"}, text(day(10)), nil)
	insert(later, []string{"finance"}, text(day(90)), text(day(20)))
	insert(lapsed, []string{}, text(day(-5)), text(day(-1)))

	ids := func(filters map[string]string, search string) []string {
		t.Helper()
		page, err := service.ListDevicesQuery(ctx, owner, ListQuery{Search: search, Sort: "createdAt", Direction: "asc", Filters: filters})
		if err != nil {
			t.Fatalf("%v %q: %v", filters, search, err)
		}
		var found []string
		for _, item := range page.Items {
			found = append(found, item.ID)
		}
		return found
	}
	want := func(label string, got []string, expected ...string) {
		t.Helper()
		if !slices.Equal(got, expected) {
			t.Errorf("%s = %v, want %v", label, got, expected)
		}
	}
	// A tag matches whole and without regard to case.
	want("tag", ids(map[string]string{"tag": "loan-pool"}, ""), soon)
	want("shared tag", ids(map[string]string{"tag": "FINANCE"}, ""), soon, later)
	want("partial tag", ids(map[string]string{"tag": "loan"}, ""))
	// The window runs from today through the given number of days. A date that
	// has passed is not upcoming.
	want("warranty 30", ids(map[string]string{"warrantyEndsWithinDays": "30"}, ""), soon)
	want("warranty 90", ids(map[string]string{"warrantyEndsWithinDays": "90"}, ""), soon, later)
	want("warranty today", ids(map[string]string{"warrantyEndsWithinDays": "0"}, ""))
	want("lease 30", ids(map[string]string{"leaseEndsWithinDays": "30"}, ""), later)
	want("tag and lease", ids(map[string]string{"tag": "finance", "leaseEndsWithinDays": "30"}, ""), later)
	// A search term finds a tag too.
	want("search tag", ids(nil, "loan-pool"), soon)
	_ = plain

	for _, filters := range []map[string]string{{"warrantyEndsWithinDays": "-1"}, {"leaseEndsWithinDays": "soon"}, {"warrantyEndsWithinDays": "99999999999"}} {
		if _, err := service.ListDevicesQuery(ctx, owner, ListQuery{Filters: filters}); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%v = %v, want invalid input", filters, err)
		}
	}
	// Without fleet.metadata.read neither a filter nor a search discloses the details.
	for _, filters := range []map[string]string{{"tag": "finance"}, {"warrantyEndsWithinDays": "30"}, {"leaseEndsWithinDays": "30"}} {
		if _, err := service.ListDevicesQuery(ctx, fleetReader, ListQuery{Filters: filters}); !errors.Is(err, ErrForbidden) {
			t.Errorf("%v with fleet.read = %v, want forbidden", filters, err)
		}
	}
	page, err := service.ListDevicesQuery(ctx, fleetReader, ListQuery{Search: "loan-pool"})
	if err != nil || len(page.Items) != 0 {
		t.Errorf("tag search with fleet.read = %+v, %v, want nothing", page, err)
	}
}
