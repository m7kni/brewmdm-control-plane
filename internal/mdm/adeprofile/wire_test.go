package adeprofile

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
)

// The console's strict parser and its browser tests read these documents, so
// they must be exactly what this package answers.
func TestConsoleDocumentsMatchTheWire(t *testing.T) {
	text := func(value string) *string { return &value }
	number := func(value int) *int { return &value }
	at := func(value string) time.Time {
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	resolved, defined := at("2026-11-30T11:00:05Z"), at("2026-11-30T10:00:02Z")
	partial := Change{ID: "22222222-2222-4222-8222-222222222222", Kind: KindAssign, ProfileUUID: text("PROFILE-ONE"), ProfileName: text("Office Macs"), Outcome: OutcomePartial, Started: true, DeviceCount: 2, AssignedCount: number(1), Readback: &Readback{Current: 1}, RequestedAt: at("2026-11-30T11:00:00Z"), ResolvedAt: &resolved}
	completed := Change{ID: "33333333-3333-4333-8333-333333333333", Kind: KindDefine, ProfileUUID: text("PROFILE-ONE"), ProfileName: text("Office Macs"), Outcome: OutcomeCompleted, Started: true, AssignedCount: number(0), RequestedAt: at("2026-11-30T10:00:00Z"), ResolvedAt: &defined}
	for name, value := range map[string]any{
		"page.json": Page{Status: "observed", AsOf: at("2026-11-30T12:00:00Z"), DevicesPerAssignment: 1000, Profiles: []Profile{{
			ID: aderead.RecordID("PROFILE-ONE"), ProfileUUID: "PROFILE-ONE", Platform: "macos", OSMajor: 26, OSMinor: 1, DefinedHere: true, ProfileName: "Office Macs",
			IsSupervised: true, IsMandatory: true, AwaitDeviceConfigured: true, SkipSetupItems: []string{"Siri", "FileVault"}, Department: text("Example IT"), SupportEmailAddress: text("help@example.test"), ObservedDevices: 1,
		}}, Unmatched: []Unmatched{{ProfileUUID: "FOREIGN-PROFILE", ObservedDevices: 2}}, Changes: []Change{partial, completed}},
		"change.json": ChangeDetail{Change: partial, Devices: []ChangeDevice{
			{ID: aderead.RecordID("SERIAL-A"), Serial: "SERIAL-A", Result: text(ResultAssigned), ObservedProfileUUID: text("PROFILE-ONE"), ObservedProfileStatus: text("assigned")},
			{ID: aderead.RecordID("SERIAL-B"), Serial: "SERIAL-B", Result: text(ResultNotAccessible), ObservedProfileUUID: text("FOREIGN-PROFILE"), ObservedProfileStatus: text("pushed"), UnansweredRequest: true},
		}},
		"options.json": Options{Platform: "macos", OSMajor: 26, OSMinor: 1, SetupItems: []SetupItem{wording(t, "FileVault"), wording(t, "Siri")}},
	} {
		raw, err := os.ReadFile("testdata/console/" + name) // #nosec G304 -- one of the three fixture names above.
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var want, got any
		if json.Unmarshal(raw, &want) != nil || json.Unmarshal(encoded, &got) != nil {
			t.Fatalf("%s is not JSON", name)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s differs from the wire:\n%s", name, encoded)
		}
	}
}

func wording(t *testing.T, key string) SetupItem {
	t.Helper()
	for _, item := range setupItems {
		if item.Key == key {
			return item
		}
	}
	t.Fatalf("%s is not worded", key)
	return SetupItem{}
}
