package inventory

import (
	"reflect"
	"strings"
	"testing"

	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

// Constructed from the pinned Apple command schemas, not from a live device.

func applePlatformTarget(operatingSystem, platform, family, enrollment string) mdmschema.Target {
	return mdmschema.Target{OS: operatingSystem, OSVersion: "27.0", Platform: platform, ModelFamily: family, Channel: "device", Enrollment: enrollment, Scope: "system", SupervisionKnown: true, Supervised: enrollment == "supervised"}
}

var (
	inventoryTV     = applePlatformTarget("tvOS", "tvos", "Apple TV", "supervised")
	inventoryWatch  = applePlatformTarget("watchOS", "watchos", "Apple Watch", "supervised")
	inventoryVision = applePlatformTarget("visionOS", "visionos", "Apple Vision", "supervised")
)

// Each platform is asked only for what Apple's schema offers it: the platforms
// have distinct inventory, and none is asked for cellular or Mac-only facts.
func TestDeviceInformationQueriesAreDistinctPerApplePlatform(t *testing.T) {
	for _, tc := range []struct {
		target mdmschema.Target
		want   []string
	}{
		{inventoryTV, []string{"Model", "ModelName", "OSVersion", "BuildVersion", "ProductName", "IsSupervised", "DeviceName"}},
		{inventoryWatch, []string{"Model", "ModelName", "OSVersion", "BuildVersion", "ProductName", "IsSupervised", "DeviceName", "DeviceCapacity", "AvailableDeviceCapacity", "IsMDMLostModeEnabled", "IsActivationLockEnabled"}},
		{inventoryVision, []string{"ModelName", "OSVersion", "BuildVersion", "ProductName", "IsSupervised", "DeviceName", "DeviceCapacity", "AvailableDeviceCapacity"}},
	} {
		got, err := deviceInformationQueries(tc.target, ^int64(0))
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s queries = %v, %v; want %v", tc.target.OS, got, err, tc.want)
		}
		if err := deviceInformationMetadata(tc.target.Platform); err != nil {
			t.Errorf("%s metadata: %v", tc.target.Platform, err)
		}
	}
	unknown := inventoryTV
	unknown.Platform, unknown.ModelFamily = "", ""
	if _, err := deviceInformationQueries(unknown, ^int64(0)); err == nil {
		t.Error("a target with no platform was queried")
	}
	if err := deviceInformationMetadata("audioos"); err == nil {
		t.Error("an unknown platform has DeviceInformation metadata")
	}
}

func TestApplePlatformRepliesKeepOnlyTheirOwnFacts(t *testing.T) {
	information, err := plist.Marshal(map[string]any{"QueryResponses": map[string]any{
		"ProductName": "AppleTV14,1", "OSVersion": "27.0", "DeviceCapacity": 128.0, "IsMDMLostModeEnabled": true, "IsAppleSilicon": true, "ServiceSubscriptions": []any{},
	}})
	if err != nil {
		t.Fatal(err)
	}
	paths := func(facts []Fact) map[string]bool {
		observed := map[string]bool{}
		for _, fact := range facts {
			observed[strings.TrimPrefix(fact.Path, "DeviceInformation/QueryResponses/")] = true
		}
		return observed
	}
	for _, tc := range []struct {
		target mdmschema.Target
		want   map[string]bool
	}{
		{inventoryTV, map[string]bool{"ProductName": true, "OSVersion": true}},
		{inventoryWatch, map[string]bool{"ProductName": true, "OSVersion": true, "DeviceCapacity": true, "IsMDMLostModeEnabled": true}},
		{inventoryVision, map[string]bool{"ProductName": true, "OSVersion": true, "DeviceCapacity": true}},
	} {
		facts, err := ProjectForTarget("DeviceInformation", information, tc.target)
		if err != nil || !reflect.DeepEqual(paths(facts), tc.want) {
			t.Errorf("%s facts = %v, %v; want %v", tc.target.OS, paths(facts), err, tc.want)
		}
	}

	applications, err := plist.Marshal(map[string]any{"InstalledApplicationList": []any{map[string]any{"Identifier": "com.example.app", "Name": "Example", "Source": "AppStore", "Path": "/Applications/Example.app"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []mdmschema.Target{inventoryTV, inventoryWatch, inventoryVision} {
		facts, err := ProjectForTarget("InstalledApplicationList", applications, target)
		if err != nil || len(facts) != 1 || facts[0].Path != InstalledApplicationsPath {
			t.Fatalf("%s applications = %+v, %v", target.OS, facts, err)
		}
		document, ok := facts[0].Value.(InstalledApplications)
		if !ok || document.State != "reported" || len(document.Items) != 1 || !reflect.DeepEqual(document.Items[0], map[string]any{"Identifier": "com.example.app", "Name": "Example"}) {
			t.Errorf("%s applications = %+v", target.OS, document)
		}
		if command := installedApplicationListCommand(target); command["ManagedAppsOnly"] != false {
			t.Errorf("%s command = %v, want every app", target.OS, command)
		}
	}

	security, err := plist.Marshal(map[string]any{"SecurityInfo": map[string]any{"PasscodePresent": true, "PasscodeCompliant": false}})
	if err != nil {
		t.Fatal(err)
	}
	facts, err := ProjectForTarget("SecurityInfo", security, inventoryWatch)
	if err != nil || len(facts) != 2 {
		t.Fatalf("watch SecurityInfo = %+v, %v", facts, err)
	}
}
