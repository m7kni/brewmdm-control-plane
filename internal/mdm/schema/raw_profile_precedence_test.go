package schema

import "testing"

// A specific generated item outranks the ANY wildcard for the same raw path, so
// a pinned key is judged by its own support entry and never by the wildcard's.
func TestRawItemMatchesSpecificItemOutranksAnyWildcard(t *testing.T) {
	const payload = "com.apple.extensiblesso"
	pinned := []string{"ExtensionData", "cacheName"}
	vendor := []string{"ExtensionData", "ExampleVendorKey"}
	var sawPinned, sawWildcard bool
	for _, item := range Items {
		if item.Family != FamilyProfile || item.Name != payload {
			continue
		}
		switch item.Path {
		case "ExtensionData.cacheName":
			sawPinned = true
			if !rawItemMatches(payload, item, pinned) || rawItemMatches(payload, item, vendor) {
				t.Fatal("pinned item must match only its own key")
			}
		case "ExtensionData.ANY":
			sawWildcard = true
			if rawItemMatches(payload, item, pinned) {
				t.Fatal("ANY wildcard matched a key that a pinned item owns")
			}
			if !rawItemMatches(payload, item, vendor) {
				t.Fatal("ANY wildcard did not match a vendor key")
			}
		}
	}
	if !sawPinned || !sawWildcard {
		t.Fatalf("generated items missing: pinned=%v wildcard=%v", sawPinned, sawWildcard)
	}
}
