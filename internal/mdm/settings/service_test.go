package settings

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func testImage(t *testing.T, encode func(*bytes.Buffer, image.Image) error) []byte {
	t.Helper()
	var buffer bytes.Buffer
	if err := encode(&buffer, image.NewRGBA(image.Rect(0, 0, 2, 3))); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestValidRequestPreservesClosedUnion(t *testing.T) {
	off, on := false, true
	pngImage := testImage(t, func(b *bytes.Buffer, i image.Image) error { return png.Encode(b, i) })
	jpegImage := testImage(t, func(b *bytes.Buffer, i image.Image) error { return jpeg.Encode(b, i, nil) })
	confirm := ConfirmationPhrase(uuid.MustParse("33333333-3333-4333-8333-333333333333"))
	for _, r := range []Request{
		{Command: "Settings", Item: "DataRoaming", Enabled: &off},
		{Command: "Settings", Item: "PersonalHotspot", Enabled: &on},
		{Command: "Settings", Item: "Bluetooth", Enabled: &off},
		{Command: "Settings", Item: "DeviceName", DeviceName: "Lab iPad"},
		{Command: "Settings", Item: "DeviceName", DeviceName: "Équipe 7 – iPad"},
		{Command: "Settings", Item: "TimeZone", TimeZone: "Europe/London"},
		{Command: "Settings", Item: "TimeZone", TimeZone: "America/Argentina/Buenos_Aires"},
		{Command: "Settings", Item: "TimeZone", TimeZone: "UTC"},
		{Command: "Settings", Item: "Wallpaper", Image: pngImage, Screen: "both"},
		{Command: "Settings", Item: "Wallpaper", Image: jpegImage, Screen: "lock"},
		{Command: "RefreshCellularPlans", ESIMServerURL: "https://carrier.example.test/esim"},
		{Command: "RefreshCellularPlans", ESIMServerURL: "https://carrier.example.test:8443/a/b?plan=1"},
		{Command: "ClearRestrictionsPassword", Confirmation: confirm},
	} {
		if !ValidRequest(r) {
			t.Fatalf("valid request refused: %+v", r)
		}
	}
	for _, r := range []Request{
		{Command: "Settings", Item: "DataRoaming"},
		{Command: "Settings", Item: "Bluetooth"},
		{Command: "Settings", Item: "Bluetooth", Enabled: &on, DeviceName: "x"},
		{Command: "Settings", Item: "Wallpaper", Enabled: &on},
		{Command: "Settings", Item: "SoftwareUpdateSettings", Enabled: &on},
		{Command: "Settings", Item: "VoiceRoaming", Enabled: &on},
		{Command: "RefreshCellularPlans", Item: "DataRoaming", Enabled: &off},
		{Command: "ClearRestrictionsPassword", Item: "PersonalHotspot", Enabled: &on},
		{Command: "settings", Item: "DataRoaming", Enabled: &off},
		{Command: "Settings", Item: "dataroaming", Enabled: &off},
		{Command: "Settings", Item: "DataRoaming", Enabled: &off, DeviceName: "x"},
		{Command: "Settings", Item: "DeviceName"},
		{Command: "Settings", Item: "DeviceName", DeviceName: " Lab"},
		{Command: "Settings", Item: "DeviceName", DeviceName: "Lab\a"},
		{Command: "Settings", Item: "DeviceName", DeviceName: "\xff"},
		{Command: "Settings", Item: "DeviceName", DeviceName: strings.Repeat("a", 256)},
		{Command: "Settings", Item: "DeviceName", DeviceName: "Lab", TimeZone: "UTC"},
		{Command: "Settings", Item: "TimeZone", TimeZone: "Local"},
		{Command: "Settings", Item: "TimeZone", TimeZone: "Nowhere/Special"},
		{Command: "Settings", Item: "TimeZone", TimeZone: "../zoneinfo/UTC"},
		{Command: "Settings", Item: "TimeZone", TimeZone: "/etc/localtime"},
		{Command: "Settings", Item: "TimeZone", TimeZone: "Europe/" + strings.Repeat("A", 64)},
		{Command: "Settings", Item: "Wallpaper", Image: pngImage},
		{Command: "Settings", Item: "Wallpaper", Image: pngImage, Screen: "3"},
		{Command: "Settings", Item: "Wallpaper", Image: []byte("GIF89a"), Screen: "both"},
		{Command: "Settings", Item: "Wallpaper", Image: pngImage[:16], Screen: "both"},
		{Command: "Settings", Item: "Wallpaper", Image: []byte{}, Screen: "both"},
		{Command: "Settings", Item: "Wallpaper", Image: append(bytes.Clone(pngImage), make([]byte, 2097152)...), Screen: "both"},
		{Command: "RefreshCellularPlans"},
		{Command: "RefreshCellularPlans", ESIMServerURL: "http://carrier.example.test/esim"},
		{Command: "RefreshCellularPlans", ESIMServerURL: "https://"},
		{Command: "RefreshCellularPlans", ESIMServerURL: "https://:443/esim"},
		{Command: "RefreshCellularPlans", ESIMServerURL: "https://operator@carrier.example.test/"},
		{Command: "RefreshCellularPlans", ESIMServerURL: "https://carrier.example.test/#x"},
		{Command: "RefreshCellularPlans", ESIMServerURL: "https://carrier.example.test/%zz"},
		{Command: "RefreshCellularPlans", ESIMServerURL: "https://carrier.example.test/a b"},
		{Command: "RefreshCellularPlans", ESIMServerURL: "https://carrier.example.test/" + strings.Repeat("a", 2048)},
		{Command: "RefreshCellularPlans", ESIMServerURL: "https://carrier.example.test/", Confirmation: confirm},
		{Command: "ClearRestrictionsPassword"},
		{Command: "ClearRestrictionsPassword", Confirmation: confirm + "\n"},
		{Command: "ClearRestrictionsPassword", Confirmation: strings.Repeat("A", 65)},
		{Command: "ClearRestrictionsPassword", Confirmation: confirm, Item: "DataRoaming"},
	} {
		if ValidRequest(r) {
			t.Fatalf("invalid request admitted: %+v", r)
		}
	}
}

func TestValidRequestBoundsWallpaperDimensions(t *testing.T) {
	limits, err := adminapi.MDMSettingsLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	// #nosec G115 -- the strict limits reader leaves room for n+1 in int.
	limit := int(limits.WallpaperImageDimensionPixels)
	for _, tc := range []struct {
		format string
		encode func(*bytes.Buffer, image.Image) error
	}{
		{"png", func(b *bytes.Buffer, i image.Image) error { return png.Encode(b, i) }},
		{"jpeg", func(b *bytes.Buffer, i image.Image) error { return jpeg.Encode(b, i, nil) }},
	} {
		t.Run(tc.format, func(t *testing.T) {
			for _, dimensions := range []struct {
				width, height int
				want          bool
			}{{limit, 1, true}, {1, limit, true}, {limit + 1, 1, false}, {1, limit + 1, false}} {
				var buffer bytes.Buffer
				if err := tc.encode(&buffer, image.NewGray(image.Rect(0, 0, dimensions.width, dimensions.height))); err != nil {
					t.Fatal(err)
				}
				r := Request{Command: CommandSettings, Item: ItemWallpaper, Image: buffer.Bytes(), Screen: "both"}
				if got := ValidRequest(r); got != dimensions.want {
					t.Errorf("%dx%d accepted=%t, want %t", dimensions.width, dimensions.height, got, dimensions.want)
				}
			}
		})
	}
}

func TestCommandFieldsAreTheClosedAppleDictionaries(t *testing.T) {
	on := true
	for _, tc := range []struct {
		r    Request
		want string
	}{
		{Request{Command: "Settings", Item: "PersonalHotspot", Enabled: &on}, "map[RequestType:Settings Settings:[map[Enabled:true Item:PersonalHotspot]]]"},
		{Request{Command: "Settings", Item: "Bluetooth", Enabled: &on}, "map[RequestType:Settings Settings:[map[Enabled:true Item:Bluetooth]]]"},
		{Request{Command: "Settings", Item: "DeviceName", DeviceName: "Lab"}, "map[RequestType:Settings Settings:[map[DeviceName:Lab Item:DeviceName]]]"},
		{Request{Command: "Settings", Item: "TimeZone", TimeZone: "Europe/London"}, "map[RequestType:Settings Settings:[map[Item:TimeZone TimeZone:Europe/London]]]"},
		{Request{Command: "Settings", Item: "Wallpaper", Image: []byte{1}, Screen: "home"}, "map[RequestType:Settings Settings:[map[Image:[1] Item:Wallpaper Where:2]]]"},
		{Request{Command: "RefreshCellularPlans", ESIMServerURL: "https://carrier.example.test/"}, "map[RequestType:RefreshCellularPlans eSIMServerURL:https://carrier.example.test/]"},
		{Request{Command: "ClearRestrictionsPassword", Confirmation: "x"}, "map[RequestType:ClearRestrictionsPassword]"},
	} {
		if got := fmt.Sprint(CommandFields(tc.r)); got != tc.want {
			t.Fatalf("%s: got %s want %s", tc.r.Kind(), got, tc.want)
		}
	}
}

// Eligible proves each kind against generated Apple support and the issued
// rights, including both rights for DataRoaming and PersonalHotspot.
func TestEligibleChecksSupervisionAndBothNetworkRights(t *testing.T) {
	device := schema.Target{OS: "iOS", OSVersion: "26.0", Channel: "device", Enrollment: "device", Scope: "system", Platform: "ios", ModelFamily: "iPhone", SupervisionKnown: true}
	supervised := device
	supervised.Enrollment, supervised.Supervised = "supervised", true
	const all = int64(8191)
	const settingsRight, networkRight = int64(2048), int64(32)
	for _, tc := range []struct {
		kind       string
		target     schema.Target
		rights     int64
		supervised bool
		right      bool
	}{
		{kind: "DeviceName", target: device, rights: all, supervised: true},
		{kind: "TimeZone", target: device, rights: all, supervised: true},
		{kind: "Wallpaper", target: device, rights: all, supervised: true},
		{kind: "ClearRestrictionsPassword", target: device, rights: all, supervised: true},
		{kind: "DeviceName", target: supervised, rights: all &^ settingsRight, right: true},
		{kind: "Wallpaper", target: supervised, rights: all &^ settingsRight, right: true},
		{kind: "DataRoaming", target: device, rights: all &^ networkRight, right: true},
		{kind: "PersonalHotspot", target: device, rights: all &^ networkRight, right: true},
		{kind: "PersonalHotspot", target: device, rights: all &^ settingsRight, right: true},
		{kind: "Bluetooth", target: device, rights: all, supervised: true},
		{kind: "Bluetooth", target: supervised, rights: all &^ settingsRight, right: true},
	} {
		err := Eligible(tc.kind, tc.target, tc.rights)
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s admitted: %v", tc.kind, err)
		}
		if tc.supervised && !errors.Is(err, schema.ErrSupervisionRequired) {
			t.Fatalf("%s refused for another reason: %v", tc.kind, err)
		}
		if tc.right && !errors.Is(err, schema.ErrAccessRightInsufficient) {
			t.Fatalf("%s refused for another reason: %v", tc.kind, err)
		}
	}
	for _, tc := range []struct {
		kind   string
		target schema.Target
	}{
		{"DeviceName", supervised}, {"TimeZone", supervised}, {"Wallpaper", supervised}, {"ClearRestrictionsPassword", supervised},
		{"DataRoaming", device}, {"PersonalHotspot", device}, {"RefreshCellularPlans", device},
		{"Bluetooth", supervised},
	} {
		if err := Eligible(tc.kind, tc.target, all); err != nil {
			t.Fatalf("%s refused: %v", tc.kind, err)
		}
	}
	// Apple names no access right for RefreshCellularPlans.
	if err := Eligible("RefreshCellularPlans", device, 0); err != nil {
		t.Fatalf("RefreshCellularPlans needs no right: %v", err)
	}
	old := supervised
	old.OSVersion = "13.7"
	if err := Eligible("TimeZone", old, all); !errors.Is(err, ErrInvalid) {
		t.Fatalf("TimeZone before iOS 14 admitted: %v", err)
	}
	user := device
	user.Enrollment = "user"
	mac := device
	mac.OS, mac.Platform, mac.ModelFamily = "macOS", "macos", "Mac"
	macUser, macUserChannel, oldMac := mac, mac, mac
	macUser.Enrollment = "user"
	macUserChannel.Channel, macUserChannel.Scope = "user", "user"
	oldMac.OSVersion = "10.9"
	for _, target := range []schema.Target{user, macUser, macUserChannel, oldMac} {
		if err := Eligible(ItemDeviceName, target, all); !errors.Is(err, ErrInvalid) {
			t.Fatalf("DeviceName admitted on %+v", target)
		}
	}
	tv, vision := supervised, supervised
	tv.OS, tv.Platform, tv.ModelFamily = "tvOS", "tvos", "Apple TV"
	vision.OS, vision.Platform, vision.ModelFamily = "visionOS", "visionos", "Apple Vision"
	for _, target := range []schema.Target{tv, vision} {
		if err := Eligible(ItemDeviceName, target, all); err != nil {
			t.Fatalf("%s rename denied: %v", target.OS, err)
		}
		if err := Eligible(ItemDeviceName, target, all&^settingsRight); !errors.Is(err, schema.ErrAccessRightInsufficient) {
			t.Fatalf("%s rename without Settings: %v", target.OS, err)
		}
	}
	if err := Eligible(ItemDeviceName, mac, all); err != nil {
		t.Fatalf("eligible Mac refused: %v", err)
	}
	if err := Eligible(ItemDeviceName, mac, all&^settingsRight); !errors.Is(err, schema.ErrAccessRightInsufficient) {
		t.Fatalf("Mac without AllowSettings: %v", err)
	}
	for _, target := range []schema.Target{user, mac} {
		for _, kind := range []string{"TimeZone", "Wallpaper", "DataRoaming", "PersonalHotspot", "Bluetooth", "RefreshCellularPlans", "ClearRestrictionsPassword"} {
			if err := Eligible(kind, target, all); !errors.Is(err, ErrInvalid) {
				t.Fatalf("%s admitted on %+v", kind, target)
			}
		}
	}
	if err := Eligible("VoiceRoaming", supervised, all); !errors.Is(err, ErrInvalid) {
		t.Fatal("unlisted Settings item admitted")
	}
}
