package schema

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

func TestBaselineEnrollmentSupervisionReasonsAreMetadataDerived(t *testing.T) {
	mac := Target{OS: "macOS", OSVersion: "26.0", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "device", Scope: "system", SupervisionKnown: true}
	for _, name := range []string{"com.apple.configuration.passcode.settings", "com.apple.configuration.diskmanagement.settings", "com.apple.configuration.services.background-tasks"} {
		for _, known := range []bool{false, true} {
			t.Run(name+"/known="+strconv.FormatBool(known), func(t *testing.T) {
				target := mac
				target.SupervisionKnown = known
				want := ErrSupervisionRequired
				if !known {
					want = ErrKnownSupervisionRequired
				}
				if err := Validate(FamilyDeclaration, name, target); !errors.Is(err, want) {
					t.Fatalf("got %v, want typed %v", err, want)
				}
			})
		}
	}
	for _, axis := range []string{"OS floor", "user enrollment", "user scope", "local enrollment", "iOS ordinary passcode"} {
		t.Run(axis, func(t *testing.T) {
			target := mac
			name := "com.apple.configuration.diskmanagement.settings"
			accept := false
			switch axis {
			case "OS floor":
				target.OSVersion = "14.0"
			case "user enrollment":
				target.Enrollment = "user"
				target.Channel = "user"
				target.Scope = "user"
			case "user scope":
				target.Scope = "user"
			case "local enrollment":
				target.Enrollment = "local"
				accept = true
			case "iOS ordinary passcode":
				target.OS = "iOS"
				target.Platform = "ios"
				target.ModelFamily = "iPhone"
				name = "com.apple.configuration.passcode.settings"
				accept = true
			}
			err := Validate(FamilyDeclaration, name, target)
			if errors.Is(err, ErrKnownSupervisionRequired) || errors.Is(err, ErrSupervisionRequired) {
				t.Fatalf("other axis mislabeled supervision: %v", err)
			}
			if (err == nil) != accept {
				t.Fatalf("err=%v accept=%v", err, accept)
			}
		})
	}
}

func TestGeneratedSupervisionADEAndSharedIPadGates(t *testing.T) {
	ios := Target{OS: "iOS", OSVersion: "27.0", Platform: "ios", ModelFamily: "iPad", Channel: "device", Enrollment: "device", Scope: "system", SupervisionKnown: true}
	supervised := ios
	supervised.Supervised = true
	supervised.Enrollment = "supervised"
	shared := supervised
	shared.SharedIPad = true
	sharedUser := shared
	sharedUser.Channel = "user"
	sharedUser.Scope = "user"
	mac := Target{OS: "macOS", OSVersion: "27.0", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true}
	adeMac := mac
	adeMac.ADE = true
	unknown := ios
	unknown.SupervisionKnown = false
	for _, tc := range []struct {
		name       string
		family     Family
		item, path string
		target     Target
		reason     string
	}{
		{"lost mode unsupervised", FamilyCommand, "EnableLostMode", "", ios, "requires supervision"},
		{"lost mode unknown supervision", FamilyCommand, "EnableLostMode", "", unknown, "requires known supervision"},
		{"lost mode supervised non ADE", FamilyCommand, "EnableLostMode", "", supervised, ""},
		{"restart iPad unsupervised", FamilyCommand, "RestartDevice", "", ios, "requires supervision"},
		{"restart iPad supervised", FamilyCommand, "RestartDevice", "", supervised, ""},
		{"restart Mac non ADE", FamilyCommand, "RestartDevice", "", mac, ""},
		{"device name unsupervised", FamilyCommand, "Settings", "Settings.DeviceName", ios, "requires supervision"},
		{"device name nested unsupervised", FamilyCommand, "Settings", "Settings.DeviceName.DeviceName", ios, "requires supervision"},
		{"device name supervised", FamilyCommand, "Settings", "Settings.DeviceName", supervised, ""},
		{"app installation unsupervised", FamilyProfile, "com.apple.applicationaccess", "allowAppInstallation", ios, "requires supervision"},
		{"app installation supervised", FamilyProfile, "com.apple.applicationaccess", "allowAppInstallation", supervised, ""},
		{"Mac supervision only", FamilyProfile, "com.apple.applicationaccess", "allowContentCaching", mac, ""},
		{"ADE command non ADE Mac", FamilyCommand, "DeviceConfigured", "", mac, "requires Automated Device Enrollment (ADE)"},
		{"ADE command ADE Mac", FamilyCommand, "DeviceConfigured", "", adeMac, ""},
		{"ADE key non ADE Mac", FamilyProfile, "com.apple.MCX.FileVault2", "ForceEnableInSetupAssistant", mac, "requires Automated Device Enrollment (ADE)"},
		{"ADE key ADE Mac", FamilyProfile, "com.apple.MCX.FileVault2", "ForceEnableInSetupAssistant", adeMac, ""},
		{"passcode ordinary iPad", FamilyDeclaration, "com.apple.configuration.passcode.settings", "", supervised, ""},
		{"passcode Shared iPad system", FamilyDeclaration, "com.apple.configuration.passcode.settings", "", shared, "Shared iPad system scope"},
		{"passcode Shared iPad user", FamilyDeclaration, "com.apple.configuration.passcode.settings", "", sharedUser, "Shared iPad user scope"},
		{"passcode key inherits empty scopes", FamilyDeclaration, "com.apple.configuration.passcode.settings", "RequireAlphanumericPasscode", shared, "Shared iPad system scope"},
		{"lost mode Shared iPad device", FamilyCommand, "EnableLostMode", "", shared, ""},
		{"lost mode Shared iPad user", FamilyCommand, "EnableLostMode", "", sharedUser, "Shared iPad user channel"},
		{"DDM Shared iPad user override", FamilyStatusItem, "management.declarations", "", sharedUser, ""},
		{"profile Shared iPad forbidden", FamilyProfile, "com.apple.sso", "", shared, "forbids Shared iPad"},
		{"key Shared iPad required", FamilyCommand, "SecurityInfo", "response.SecurityInfo.AutoLockTime", supervised, "requires Shared iPad"},
		{"key Shared iPad ignored is legal", FamilyCommand, "DeviceLock", "Message", shared, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateKey(tc.family, tc.item, tc.path, tc.target)
			if tc.reason == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("got %v, want reason %q", err, tc.reason)
			}
		})
	}
}
