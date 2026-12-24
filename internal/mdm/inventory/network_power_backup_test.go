package inventory

import (
	"reflect"
	"slices"
	"testing"
	"time"

	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

func TestDeviceInformationNetworkPowerBackup(t *testing.T) {
	info := mdmschema.AppleAccessRightBits["AllowQueryDeviceInformation"]
	network := mdmschema.AppleAccessRightBits["AllowQueryNetworkInformation"]
	mac := applePlatformTarget("macOS", "macos", "Mac", "device")
	oldMac := mac
	oldMac.OSVersion = "13.2"
	phone := iosInventoryTarget()
	personal := phone
	personal.Enrollment, personal.Supervised = "user", false
	backup := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	values := map[string]any{
		"WiFiMAC": "02:00:00:00:00:01", "BluetoothMAC": "02:00:00:00:00:02", "EthernetMAC": "02:00:00:00:00:03",
		"HostName": "synthetic.example.test", "LocalHostName": "synthetic-local", "BatteryLevel": 0.0,
		"IsCloudBackupEnabled": false, "LastCloudBackupDate": backup,
	}
	raw, err := plist.Marshal(map[string]any{"QueryResponses": values})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name              string
		target            mdmschema.Target
		rights            int64
		query, projection []string
	}{
		{"Mac", mac, info | network, []string{"WiFiMAC", "BluetoothMAC", "EthernetMAC", "HostName", "LocalHostName", "BatteryLevel"}, nil},
		{"before Mac battery support", oldMac, info | network, []string{"WiFiMAC", "BluetoothMAC", "EthernetMAC", "HostName", "LocalHostName"}, nil},
		{"phone", phone, info | network, []string{"WiFiMAC", "BluetoothMAC", "BatteryLevel", "IsCloudBackupEnabled", "LastCloudBackupDate"}, nil},
		{"information right only", phone, info, []string{"BatteryLevel", "IsCloudBackupEnabled", "LastCloudBackupDate"}, []string{"WiFiMAC", "BluetoothMAC", "BatteryLevel", "IsCloudBackupEnabled", "LastCloudBackupDate"}},
		{"network right only", mac, network, []string{"WiFiMAC", "BluetoothMAC", "EthernetMAC"}, []string{"WiFiMAC", "BluetoothMAC", "EthernetMAC", "HostName", "LocalHostName", "BatteryLevel"}},
		{"User Enrollment", personal, info | network, []string{"BatteryLevel"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			queries, err := deviceInformationQueries(tc.target, tc.rights)
			if err != nil {
				t.Fatal(err)
			}
			for key := range values {
				if slices.Contains(queries, key) != slices.Contains(tc.query, key) {
					t.Errorf("query %s: got %v", key, queries)
				}
			}
			facts, err := ProjectForTarget("DeviceInformation", raw, tc.target)
			if err != nil {
				t.Fatal(err)
			}
			wanted := tc.projection
			if wanted == nil {
				wanted = tc.query
			}
			observed := map[string]any{}
			for _, fact := range facts {
				observed[fact.Path] = fact.Value
			}
			for key, value := range values {
				got := observed["DeviceInformation/QueryResponses/"+key]
				if !slices.Contains(wanted, key) {
					value = nil
				}
				if !reflect.DeepEqual(got, value) {
					t.Errorf("projection %s = %#v, want %#v", key, got, value)
				}
			}
		})
	}
	unknown, err := plist.Marshal(map[string]any{"QueryResponses": map[string]any{"BatteryLevel": -1.0, "LastCloudBackupDate": "not a plist date"}})
	if err != nil {
		t.Fatal(err)
	}
	facts, err := ProjectForTarget("DeviceInformation", unknown, phone)
	if err != nil || len(facts) != 0 {
		t.Fatalf("invalid or unknown values projected: %v %v", facts, err)
	}
}
