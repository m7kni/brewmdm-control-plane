package applebusiness

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"
)

func TestAssignmentDocumentMatchesAppleFixture(t *testing.T) {
	payload, err := json.Marshal(AssignmentRequest{ServerID: "fixture-mdm", DeviceIDs: []OrgDeviceID{"fixture-device-a", "fixture-device-b"}})
	if err != nil {
		t.Fatal(err)
	}
	fixture, err := os.ReadFile("testdata/assign-devices.json")
	if err != nil {
		t.Fatal(err)
	}
	var got, want any
	if json.Unmarshal(payload, &got) != nil || json.Unmarshal(fixture, &want) != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("assignment does not encode the documented activity and resource linkages")
	}
	for _, request := range []AssignmentRequest{
		{ServerID: "fixture-mdm"},
		{ServerID: "fixture-mdm", DeviceIDs: []OrgDeviceID{"fixture-device-a", "fixture-device-a"}},
		{ServerID: "fixture-mdm", DeviceIDs: []OrgDeviceID{"../fixture-device-a"}},
		{DeviceIDs: []OrgDeviceID{"fixture-device-a"}},
	} {
		if _, err := json.Marshal(request); !errors.Is(err, ErrInvalidInput) {
			t.Fatal("encoder accepted empty, duplicate or malformed resource linkage")
		}
	}
}
