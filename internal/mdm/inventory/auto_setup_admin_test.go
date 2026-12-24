package inventory

import (
	"reflect"
	"slices"
	"testing"

	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

// AutoSetupAdminAccounts is asked only of an ADE Mac (Apple's tables require
// ADE for the query), so every other enrolment's DeviceInformation command is
// unchanged.
func TestAutoSetupAdminAccountsIsQueriedOnlyOnADEMacs(t *testing.T) {
	mac := mdmschema.Target{OS: "macOS", OSVersion: "15.1", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "device", Scope: "system", SupervisionKnown: true}
	ade := mac
	ade.ADE = true
	plain, err := deviceInformationQueries(mac, ^int64(0))
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(plain, "AutoSetupAdminAccounts") {
		t.Fatalf("non-ADE Mac asked for AutoSetupAdminAccounts: %v", plain)
	}
	withADE, err := deviceInformationQueries(ade, ^int64(0))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(withADE, "AutoSetupAdminAccounts") || !slices.Equal(slices.DeleteFunc(slices.Clone(withADE), func(q string) bool { return q == "AutoSetupAdminAccounts" }), plain) {
		t.Fatalf("ADE Mac queries %v, plain %v", withADE, plain)
	}
}

// The projection keeps each reported account's GUID and short name, and a
// reply without the key projects exactly what it did before.
func TestProjectKeepsAutoSetupAdminAccountGUIDs(t *testing.T) {
	base := map[string]any{"Model": "Mac15,6", "OSVersion": "15.1"}
	before, err := plist.Marshal(map[string]any{"QueryResponses": base})
	if err != nil {
		t.Fatal(err)
	}
	plainFacts, err := Project("DeviceInformation", before)
	if err != nil {
		t.Fatal(err)
	}
	withAccounts := map[string]any{"Model": "Mac15,6", "OSVersion": "15.1", "AutoSetupAdminAccounts": []any{
		map[string]any{"GUID": "F7C60A02-E0AB-4C87-8356-E0CC11568043", "shortName": "fleetadmin", "passwordHash": []byte("never-kept")},
	}}
	raw, err := plist.Marshal(map[string]any{"QueryResponses": withAccounts})
	if err != nil {
		t.Fatal(err)
	}
	facts, err := Project("DeviceInformation", raw)
	if err != nil {
		t.Fatal(err)
	}
	want := append(slices.Clone(plainFacts),
		Fact{Path: "DeviceInformation/QueryResponses/AutoSetupAdminAccounts/0/GUID", Value: "F7C60A02-E0AB-4C87-8356-E0CC11568043"},
		Fact{Path: "DeviceInformation/QueryResponses/AutoSetupAdminAccounts/0/shortName", Value: "fleetadmin"},
	)
	if !reflect.DeepEqual(facts, want) {
		t.Fatalf("facts %+v, want %+v", facts, want)
	}
}
