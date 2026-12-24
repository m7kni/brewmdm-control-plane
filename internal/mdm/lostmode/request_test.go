package lostmode

import (
	"errors"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func TestValidRequestFieldRules(t *testing.T) {
	runes := func(n int) string { return strings.Repeat("é", n) }
	enable := func(message string) Request { return Request{Command: "EnableLostMode", Message: message} }
	for _, tc := range []struct {
		name    string
		request Request
		want    bool
	}{
		{"255 multi-byte runes", enable(runes(MaximumFieldLength)), true},
		{"256 multi-byte runes", enable(runes(MaximumFieldLength + 1)), false},
		{"255 ASCII bytes", enable(strings.Repeat("m", MaximumFieldLength)), true},
		{"255 runes is more than 255 bytes", enable(runes(MaximumFieldLength)), len(runes(MaximumFieldLength)) > MaximumFieldLength},
		{"phone number at the bound", Request{Command: "EnableLostMode", PhoneNumber: runes(MaximumFieldLength)}, true},
		{"phone number over the bound", Request{Command: "EnableLostMode", PhoneNumber: runes(MaximumFieldLength + 1)}, false},
		{"footnote at the bound", Request{Command: "EnableLostMode", Message: "m", Footnote: runes(MaximumFieldLength)}, true},
		{"footnote over the bound", Request{Command: "EnableLostMode", Message: "m", Footnote: runes(MaximumFieldLength + 1)}, false},
		{"leading space", enable(" found"), false},
		{"trailing space", enable("found "), false},
		{"trailing newline", enable("found\n"), false},
		{"interior space", enable("call me"), true},
		{"control character", enable("a\x07b"), false},
		{"tab inside", enable("a\tb"), false},
		{"NUL", enable("a\x00b"), false},
		{"invalid UTF-8", enable("a\xffb"), false},
		{"footnote control character", Request{Command: "EnableLostMode", Message: "m", Footnote: "a\x1bb"}, false},
		{"phone number padded", Request{Command: "EnableLostMode", PhoneNumber: "555 "}, false},
		{"message only", Request{Command: "EnableLostMode", Message: "m"}, true},
		{"phone number only", Request{Command: "EnableLostMode", PhoneNumber: "555"}, true},
		{"message, phone number and footnote", Request{Command: "EnableLostMode", Message: "m", PhoneNumber: "555", Footnote: "f"}, true},
		{"footnote only", Request{Command: "EnableLostMode", Footnote: "f"}, false},
		{"no text at all", Request{Command: "EnableLostMode"}, false},
		{"unknown command", Request{Command: "EraseDevice"}, false},
		{"empty command", Request{}, false},
		{"command is case sensitive", Request{Command: "enablelostmode", Message: "m"}, false},
		{"disable bare", Request{Command: "DisableLostMode"}, true},
		{"sound bare", Request{Command: "PlayLostModeSound"}, true},
		{"location bare", Request{Command: "DeviceLocation"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidRequest(tc.request); got != tc.want {
				t.Fatalf("ValidRequest(%d-byte message) = %t; want %t", len(tc.request.Message), got, tc.want)
			}
		})
	}
	for _, command := range []string{"DisableLostMode", "PlayLostModeSound", "DeviceLocation"} {
		for field, request := range map[string]Request{
			"message":      {Command: command, Message: "m"},
			"phone number": {Command: command, PhoneNumber: "555"},
			"footnote":     {Command: command, Footnote: "f"},
		} {
			if ValidRequest(request) {
				t.Fatalf("%s accepted a %s", command, field)
			}
		}
	}
	if len(Commands) != 4 {
		t.Fatalf("closed command set = %v; want four commands", Commands)
	}
	for _, command := range Commands {
		accepted := Request{Command: command}
		if command == "EnableLostMode" {
			accepted.Message = "found"
		}
		if !ValidRequest(accepted) {
			t.Fatalf("%s has no accepted form", command)
		}
	}
}

func TestEligibleRequiresSupervisedDeviceChannelIOS(t *testing.T) {
	// iPadOS reports the iOS family, so one target shape covers iPhone and iPad.
	supervised := schema.Target{OS: "iOS", OSVersion: "27.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true}
	ipad := supervised
	ipad.ModelFamily = "iPad"
	macOS := supervised
	macOS.OS, macOS.Platform, macOS.ModelFamily = "macOS", "macos", "Mac"
	userChannel := supervised
	userChannel.Channel = "user"
	userScope := supervised
	userScope.Scope = "user"
	userEnrolment := supervised
	userEnrolment.Enrollment = "user"
	unsupervised := supervised
	unsupervised.Supervised, unsupervised.Enrollment = false, "device"
	unknownSupervision := unsupervised
	unknownSupervision.SupervisionKnown = false

	for _, command := range Commands {
		t.Run(command, func(t *testing.T) {
			for _, tc := range []struct {
				name   string
				target schema.Target
			}{
				{"OS other than iOS", macOS},
				{"channel other than device", userChannel},
				{"scope other than system", userScope},
				{"user enrolment", userEnrolment},
				{"unsupervised", unsupervised},
				{"unknown supervision", unknownSupervision},
			} {
				if err := Eligible(command, tc.target); !errors.Is(err, ErrIneligible) {
					t.Fatalf("%s: Eligible = %v; want ErrIneligible", tc.name, err)
				}
			}
			for name, target := range map[string]schema.Target{"supervised iPhone": supervised, "supervised iPad": ipad} {
				if err := Eligible(command, target); err != nil {
					t.Fatalf("%s: Eligible = %v; want nil", name, err)
				}
			}
		})
	}
}

// TestLostModeCommandsNeedNoIssuedAccessRight pins the generated Apple metadata
// the service's access-right check reads: all four commands are listed with
// access right None, so no issued rights bit gates them today.
func TestLostModeCommandsNeedNoIssuedAccessRight(t *testing.T) {
	target := schema.Target{OS: "iOS", OSVersion: "27.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true}
	for _, command := range Commands {
		right, err := schema.RequiredAccessRight(command, target)
		if err != nil || right != "" {
			t.Fatalf("%s required access right = %q, %v; want none", command, right, err)
		}
	}
}
