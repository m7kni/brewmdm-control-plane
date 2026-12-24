package pkgcatalogue

import (
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
)

// One page is the first items of both lists in item order, and the cursor names
// the last of them, so a continuation neither skips nor repeats an item.
func TestTrimManagedPageMergesInItemOrder(t *testing.T) {
	t.Parallel()
	id := func(n byte) uuid.UUID { return uuid.UUID{15: n} }
	for name, test := range map[string]struct {
		packages, apps         []byte
		keepPackages, keepApps []byte
		last                   byte
		more                   bool
	}{
		"fits":          {[]byte{1}, []byte{2, 3}, []byte{1}, []byte{2, 3}, 0, false},
		"interleaved":   {[]byte{1, 4, 6}, []byte{2, 5}, []byte{1, 4}, []byte{2}, 4, true},
		"apps last":     {[]byte{1, 2}, []byte{3, 4}, []byte{1, 2}, []byte{3}, 3, true},
		"apps only":     {nil, []byte{1, 2, 3, 4}, nil, []byte{1, 2, 3}, 3, true},
		"packages only": {[]byte{1, 2, 3, 4}, nil, []byte{1, 2, 3}, nil, 3, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var packages []deviceOffer
			var apps []appsbooks.StoreOffer
			for _, n := range test.packages {
				packages = append(packages, deviceOffer{item: id(n)})
			}
			for _, n := range test.apps {
				apps = append(apps, appsbooks.StoreOffer{ItemID: id(n)})
			}
			last, more := trimManagedPage(&packages, &apps, 3)
			var gotPackages, gotApps []byte
			for _, offer := range packages {
				gotPackages = append(gotPackages, offer.item[15])
			}
			for _, offer := range apps {
				gotApps = append(gotApps, offer.ItemID[15])
			}
			if last != id(test.last) || more != test.more || !slices.Equal(gotPackages, test.keepPackages) || !slices.Equal(gotApps, test.keepApps) {
				t.Fatalf("packages %v apps %v last %v more %v", gotPackages, gotApps, last, more)
			}
		})
	}
}
