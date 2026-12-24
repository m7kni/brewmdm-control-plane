package appsbooks

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// The device's app.managed.list entry for the published declaration decides a
// declared install's outcome; an entry for another declaration, or a list the
// device has not reported, leaves declaration-assigned in place.
func TestDeclaredOutcomeReadsTheDevicesEntryForThePublishedDeclaration(t *testing.T) {
	const declaration = "app.brewmdm.managed-app.fixture"
	assignedAt := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	observed := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	assigned := AssignmentInstall{State: InstallDeclarationAssigned, At: assignedAt}
	facts := func(itemState string, entries ...map[string]any) statusfacts.DeviceFacts {
		value, err := json.Marshal(entries)
		if err != nil {
			t.Fatal(err)
		}
		return statusfacts.DeviceFacts{Items: []statusfacts.Item{{StatusItem: "app.managed.list", State: itemState, Value: value}}}
	}
	entry := func(declaration, state string) map[string]any {
		return map[string]any{"identifier": "app.example.fixture", "declaration-identifier": declaration, "state": state, "observedAt": observed}
	}
	for _, c := range []struct {
		name   string
		facts  statusfacts.DeviceFacts
		state  string
		reason string
		at     time.Time
	}{
		{"managed", facts("reported", entry(declaration, "managed")), InstallManaged, "", observed},
		{"failed", facts("partial", entry(declaration, "failed")), InstallFailed, "", observed},
		{"downloading", facts("reported", entry(declaration, "downloading")), InstallDeclarationReported, "downloading", observed},
		{"required but removed", facts("reported", entry(declaration, "managed-but-uninstalled")), InstallDeclarationReported, "managed-but-uninstalled", observed},
		{"another declaration", facts("reported", entry("operator.managed-app", "managed")), InstallDeclarationAssigned, "", assignedAt},
		{"not reported", facts("unreported"), InstallDeclarationAssigned, "", assignedAt},
		{"no list", statusfacts.Unreported(), InstallDeclarationAssigned, "", assignedAt},
	} {
		got, _ := declaredOutcome(c.facts, declaration, assigned)
		reason := ""
		if got.Reason != nil {
			reason = *got.Reason
		}
		if got.State != c.state || reason != c.reason || !got.At.Equal(c.at) {
			t.Errorf("%s: outcome = %s (%q) at %s, want %s (%q) at %s", c.name, got.State, reason, got.At, c.state, c.reason, c.at)
		}
	}
}
