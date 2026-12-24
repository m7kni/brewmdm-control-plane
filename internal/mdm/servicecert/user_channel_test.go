package servicecert

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
)

func userChannelSettings() Settings {
	settings := testSettings()
	settings.Channel = ChannelUser
	settings.Subject = []SubjectAttribute{{Type: "CN", Value: "{{user_short_name}}"}, {Type: "O", Value: "Example Lab"}}
	settings.SubjectAltName = SubjectAltName{RFC822Name: "{{user_email}}"}
	settings.VPN = nil
	return settings
}

// #1601 AC1, AC2: a configuration chooses the device or user channel, and
// only a user-channel configuration may name the user's short name or email.
func TestChannelChoiceAndUserTemplatesValidate(t *testing.T) {
	limits := testLimits(t)
	if err := Validate(userChannelSettings(), limits, "https://mdm.example.test"); err != nil {
		t.Fatalf("user-channel configuration refused: %v", err)
	}
	device := userChannelSettings()
	device.Channel = ChannelDevice
	if err := Validate(device, limits, "https://mdm.example.test"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("device channel with a user template = %v", err)
	}
	device.Channel = ""
	if err := Validate(device, limits, "https://mdm.example.test"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("default channel with a user template = %v", err)
	}
	unknown := testSettings()
	unknown.Channel = "shared"
	if err := Validate(unknown, limits, "https://mdm.example.test"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown channel = %v", err)
	}
	sole := userChannelSettings()
	sole.SoleManagementRoute = true
	if err := Validate(sole, limits, "https://mdm.example.test"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("user-channel Wi-Fi as the sole management route = %v", err)
	}
	if testSettings().DeliveryChannel() != ChannelDevice || userChannelSettings().DeliveryChannel() != ChannelUser {
		t.Fatal("delivery channel")
	}
	targets := SaveTargetsFor(userChannelSettings())
	if len(targets) != 1 || targets[0].Channel != ChannelUser || targets[0].Platform != "macos" {
		t.Fatalf("user-channel save targets = %+v", targets)
	}
}

// #1601 AC1, AC2, AC4: a user-channel profile installs into the user's
// keychain with the user's values, and a missing user value is refused as an
// unresolved template.
func TestUserChannelProfileCarriesTheUserValues(t *testing.T) {
	facts := testDevice()
	facts.UserShortName, facts.UserEmail = "alex", "alex@example.test"
	raw, err := RenderProfile(RenderInput{Slug: "user-identity", Settings: userChannelSettings(), Challenge: []byte(testChallenge), Device: facts, DeliveryID: uuid.New(), Target: MacUserTarget("15.0")})
	if err != nil {
		t.Fatal(err)
	}
	var profile struct {
		PayloadScope   string           `plist:"PayloadScope"`
		PayloadContent []map[string]any `plist:"PayloadContent"`
	}
	if err := plist.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	if profile.PayloadScope != "User" {
		t.Fatalf("PayloadScope = %q", profile.PayloadScope)
	}
	var scep map[string]any
	for _, payload := range profile.PayloadContent {
		if payload["PayloadType"] == PayloadTypeSCEP {
			scep = payload["PayloadContent"].(map[string]any)
		}
	}
	subject := scep["Subject"].([]any)[0].([]any)[0].([]any)
	if subject[0] != "CN" || subject[1] != "alex" || scep["SubjectAltName"].(map[string]any)["rfc822Name"] != "alex@example.test" {
		t.Fatalf("SCEP subject %v alt %v", scep["Subject"], scep["SubjectAltName"])
	}
	for name, missing := range map[string]DeviceFacts{
		"no email":      {EnrolmentID: facts.EnrolmentID, SerialNumber: facts.SerialNumber, HardwareUDID: facts.HardwareUDID, UserShortName: "alex"},
		"no short name": {EnrolmentID: facts.EnrolmentID, SerialNumber: facts.SerialNumber, HardwareUDID: facts.HardwareUDID, UserEmail: "alex@example.test"},
	} {
		if _, err := RenderProfile(RenderInput{Slug: "user-identity", Settings: userChannelSettings(), Challenge: []byte(testChallenge), Device: missing, DeliveryID: uuid.New(), Target: MacUserTarget("15.0")}); !errors.Is(err, errUnresolvedTemplate) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// The device channel keeps the system scope.
	device, err := RenderProfile(RenderInput{Slug: "lab-network", Settings: testSettings(), Challenge: []byte(testChallenge), Device: testDevice(), DeliveryID: uuid.New(), Target: MacDeviceTarget("15.0")})
	if err != nil {
		t.Fatal(err)
	}
	if err := plist.Unmarshal(device, &profile); err != nil || profile.PayloadScope != "System" {
		t.Fatalf("device-channel scope %q %v", profile.PayloadScope, err)
	}
}
