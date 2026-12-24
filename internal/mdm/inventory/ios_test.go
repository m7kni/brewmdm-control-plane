package inventory

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

func iosInventoryTarget() mdmschema.Target {
	return mdmschema.Target{OS: "iOS", OSVersion: "26.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "device", Scope: "system", SupervisionKnown: true, Supervised: true}
}

// Schema-shaped synthetic fixture, not evidence from a live device.
func TestIOSInventoryTypedFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/ios-device-information.plist")
	if err != nil {
		t.Fatal(err)
	}
	facts, err := ProjectForTarget("DeviceInformation", raw, iosInventoryTarget())
	if err != nil {
		t.Fatal(err)
	}
	observed := map[string]any{}
	for _, f := range facts {
		observed[f.Path] = f.Value
	}
	for _, key := range []string{"IsMDMLostModeEnabled", "IsMultiUser", "IsNetworkTethered", "DataRoamingEnabled"} {
		if v, ok := observed["DeviceInformation/QueryResponses/"+key].(bool); !ok || v {
			t.Errorf("missing typed false for %s", key)
		}
	}
	for _, key := range []string{"IsActivationLockEnabled", "PersonalHotspotEnabled"} {
		if v, ok := observed["DeviceInformation/QueryResponses/"+key].(bool); !ok || !v {
			t.Errorf("missing typed true for %s", key)
		}
	}
	v := observed["DeviceInformation/QueryResponses/ServiceSubscriptions"]
	if v == nil || reflect.TypeOf(v).Kind() != reflect.Struct {
		t.Fatalf("subscriptions are not a typed observation: %T", v)
	}
	encoded, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var value struct {
		SchemaVersion int              `json:"schemaVersion"`
		State         string           `json:"state"`
		Items         []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(encoded, &value); err != nil {
		t.Fatal(err)
	}
	if value.SchemaVersion != 1 || value.State != "reported" || len(value.Items) != 2 {
		t.Fatalf("subscription shape: %s", encoded)
	}
	if value.Items[0]["IsVoicePreferred"] != false || value.Items[0]["IMEI"] != "SYNTHETIC-IMEI" || value.Items[1]["IsDataPreferred"] != false {
		t.Fatalf("lost subscription values: %s", encoded)
	}
	if _, exists := value.Items[1]["IsRoaming"]; exists {
		t.Fatal("missing subscription value invented false")
	}
	if strings.Contains(string(encoded), "must-not-project") {
		t.Fatal("unknown subscription retained")
	}
	if _, exists := observed["DeviceInformation/QueryResponses/FutureDeviceField"]; exists {
		t.Fatal("unknown field projected")
	}
}

func TestIOSInventoryInvalidSubscriptionsAreUnavailableNotPartial(t *testing.T) {
	cases := []any{"not-array", []any{"not-dictionary"}, []any{map[string]any{"IsRoaming": "false"}}, []any{map[string]any{"Label": strings.Repeat("x", maxScalarBytes+1)}}}
	for _, input := range cases {
		raw, err := plist.Marshal(map[string]any{"QueryResponses": map[string]any{"ServiceSubscriptions": input}})
		if err != nil {
			t.Fatal(err)
		}
		facts, err := ProjectForTarget("DeviceInformation", raw, iosInventoryTarget())
		if err != nil {
			t.Fatal(err)
		}
		var encoded []byte
		for _, f := range facts {
			if f.Path == "DeviceInformation/QueryResponses/ServiceSubscriptions" {
				encoded, err = json.Marshal(f.Value)
				if err != nil {
					t.Fatal(err)
				}
			}
		}
		var v struct {
			State string `json:"state"`
			Items any    `json:"items"`
		}
		if json.Unmarshal(encoded, &v) != nil || v.State != "invalid" || v.Items != nil {
			t.Errorf("malformed subscription did not withdraw all usable values: %s", encoded)
		}
	}
}

func TestIOSInventorySubscriptionAbsenceEmptyAndSupport(t *testing.T) {
	raw, err := plist.Marshal(map[string]any{"QueryResponses": map[string]any{"ServiceSubscriptions": []any{}}})
	if err != nil {
		t.Fatal(err)
	}
	facts, err := ProjectForTarget("DeviceInformation", raw, iosInventoryTarget())
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != 1 {
		t.Fatalf("empty reported array missing: %#v", facts)
	}
	encoded, _ := json.Marshal(facts[0].Value)
	if !strings.Contains(string(encoded), `"items":[]`) {
		t.Fatalf("empty array not represented: %s", encoded)
	}
	for _, change := range []func(*mdmschema.Target){func(v *mdmschema.Target) { v.Platform = "macos"; v.ModelFamily = "Mac"; v.OS = "macOS" }, func(v *mdmschema.Target) { v.OSVersion = "11.0" }, func(v *mdmschema.Target) { v.Enrollment = "user" }} {
		target := iosInventoryTarget()
		change(&target)
		f, err := ProjectForTarget("DeviceInformation", raw, target)
		if err != nil || len(f) != 0 {
			t.Errorf("unsupported target projected cellular data: %#v %v", f, err)
		}
	}
	absent, _ := plist.Marshal(map[string]any{"QueryResponses": map[string]any{}})
	f, err := ProjectForTarget("DeviceInformation", absent, iosInventoryTarget())
	if err != nil || len(f) != 0 {
		t.Fatal("absent subscriptions invented observation")
	}
}
