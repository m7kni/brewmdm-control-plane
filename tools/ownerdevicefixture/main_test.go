package main

import (
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
)

// The fixture stands for an owner read of a correlated Mac, so its typed facts
// are the view a read presents: exactly the Mac subscription's items, at the
// presentation version that names them, with none of the iOS-only items.
func TestOwnerDeviceFixtureTypedFactsAreTheMacView(t *testing.T) {
	macItems := declarative.StatusItemsForTarget(schema.Target{OS: "macOS", Platform: "macos"})
	device, ok := ownerResponseFixtures()["getDevice"].(ownerread.Device)
	if !ok || device.DDMFacts == nil {
		t.Fatalf("getDevice fixture carries no typed facts: %#v", ownerResponseFixtures()["getDevice"])
	}
	document := device.DDMFacts.DeviceFacts
	if document.SchemaVersion != statusfacts.SchemaVersionV6 {
		t.Fatalf("fixture typed facts are version %d, want the Mac view %d", document.SchemaVersion, statusfacts.SchemaVersionV6)
	}
	if err := statusfacts.Validate(document); err != nil {
		t.Fatalf("fixture typed facts are not a registered document: %v", err)
	}
	v6, err := statusfacts.DefinitionsForVersion(statusfacts.SchemaVersionV6)
	if err != nil || len(document.Items) != len(v6) {
		t.Fatalf("fixture carries %d typed items, the Mac view has %d (%v)", len(document.Items), len(v6), err)
	}
	for _, item := range document.Items {
		if !slices.Contains(macItems, item.StatusItem) {
			t.Errorf("fixture carries %s, which a Mac never subscribes to", item.StatusItem)
		}
	}
	for _, name := range []string{"device.identifier.serial-number", "device.model.family", "enhanced-logging.status"} {
		found := false
		for _, item := range document.Items {
			found = found || item.StatusItem == name
		}
		if !found {
			t.Errorf("the Mac view lacks %s, which macOS supports", name)
		}
	}
}
