package declarative

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Apple's device.operating-system.family is a free string ("such as macOS or
// iOS"). An iPad reporting either iOS or iPadOS is on the iOS platform axis; an
// iPhone reporting iPadOS is a contradiction and withdraws the target.
// Constructed from the pinned Apple status-item schema, not a recording.
func TestIPadOperatingSystemFamilyMapsToTheIOSPlatform(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, device, report, platform, family, version string
	}{
		{"ipad-ios", "iPad14,1", `{"StatusItems":{"device.model.family":"iPad","device.model.identifier":"iPad14,1","device.operating-system.family":"iOS","device.operating-system.version":"18.0"},"Errors":[]}`, "ios", "iPad", "18.0"},
		{"ipad-ipados", "iPad14,1", `{"StatusItems":{"device.model.family":"iPad","device.model.identifier":"iPad14,1","device.operating-system.family":"iPadOS","device.operating-system.version":"18.0"},"Errors":[]}`, "ios", "iPad", "18.0"},
		{"iphone-ipados", "iPhone16,2", `{"StatusItems":{"device.model.family":"iPhone","device.model.identifier":"iPhone16,2","device.operating-system.family":"iPadOS","device.operating-system.version":"18.0"},"Errors":[]}`, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, h, engine, id := statusEngine(t)
			// The authenticated DeviceInformation path establishes the device
			// identity and authentication generation, as on a real device.
			establishStatusDeviceInformation(ctx, t, h, id, tc.device, "18.0")
			if err := serveStatus(ctx, t, engine, id, tc.report); err != nil {
				t.Fatal(err)
			}
			target, err := validationtarget.Read(ctx, mdmdb.New(h.ApplicationPool()), id)
			if err != nil || target.Platform != tc.platform || target.ModelFamily != tc.family || target.OSVersion != tc.version {
				t.Fatalf("target=%+v err=%v, want %q %q %q", target, err, tc.platform, tc.family, tc.version)
			}
			if tc.platform == "ios" && target.OS != "iOS" {
				t.Fatalf("an iPad on the iOS axis has OS %q", target.OS)
			}
		})
	}
}
