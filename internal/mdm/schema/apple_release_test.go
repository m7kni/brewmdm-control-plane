package schema

import (
	"slices"
	"testing"
)

func TestApple27_3ReleaseBoundaries(t *testing.T) {
	const siri = "com.apple.configuration.siri.settings"
	for _, tc := range []struct {
		version   string
		available bool
	}{
		{"27.2.9", false}, {"27.3", true}, {"27.3.1", true}, {"28.0", true},
	} {
		t.Run(tc.version, func(t *testing.T) {
			phone := payloadTarget("iOS", "system")
			phone.OSVersion = tc.version
			shared := phone
			shared.ADE, shared.SharedIPad, shared.ModelFamily = true, true, "iPad"
			check := func(label string, err error, want bool) {
				t.Helper()
				if (err == nil) != want {
					t.Errorf("%s availability = %v, want %v (err %v)", label, err == nil, want, err)
				}
			}
			check("Siri system", Validate(FamilyDeclaration, siri, shared), tc.available)
			check("Siri Enabled system", ValidateKey(FamilyDeclaration, siri, "Enabled", shared), false)
			check("Siri Enabled phone", ValidateKey(FamilyDeclaration, siri, "Enabled", phone), true)
			for _, key := range []string{"AllowAutomaticNotes", "AllowLiveRewind"} {
				check(key, ValidateDeclarationKey(siri, key, phone), false)
				check(key+" payload", ValidateDeclarationPayload(siri, map[string]any{key: true}, phone), false)
			}
			check("battery", ValidateKey(FamilyDeclaration, "com.apple.configuration.battery.settings", "ShipMode", phone), tc.available)
			check("battery status", Validate(FamilyStatusItem, BatteryShipModeStatus, phone), tc.available)
			check("battery status shared", Validate(FamilyStatusItem, BatteryShipModeStatus, shared), false)
			const guest = "Settings.SharedDeviceConfiguration.AuthenticatedTemporarySession.Enabled"
			check("guest", ValidateKey(FamilyCommand, "Settings", guest, shared), tc.available)
			check("guest phone", ValidateKey(FamilyCommand, "Settings", guest, phone), false)
			for _, key := range []string{"AuthenticatedTemporarySession", "UseManagedAccountPasswordAsDevicePasscode"} {
				check(key, ValidateKey(FamilyCommand, "DeviceInformation", "Queries.QueriesItem."+key, shared), tc.available)
			}
			shared.Channel, shared.Scope = "user", "user"
			check("Siri Enabled user", ValidateKey(FamilyDeclaration, siri, "Enabled", shared), true)
		})
	}
	for _, version := range []string{"", "27.3beta", "28..0", "28.999999999999"} {
		if Apple27_3OrLater(Target{OSVersion: version}) {
			t.Errorf("malformed version %q admitted", version)
		}
	}
}

func TestBatteryShipModeReleaseStates(t *testing.T) {
	want := []string{"normal", "preparing", "shippable", "reverting", "error", "not-applicable"}
	if !slices.Equal(batteryShipModeStates, want) {
		t.Fatalf("battery states %q, want %q", batteryShipModeStates, want)
	}
	for _, state := range want {
		if !ValidBatteryShipMode(state) {
			t.Errorf("refused %s", state)
		}
	}
	if ValidBatteryShipMode("Normal") || ValidBatteryShipMode("") {
		t.Fatal("unlisted battery state accepted")
	}
}

func TestExchangeGraphReleaseFloor(t *testing.T) {
	descriptor, found, err := LookupBuilderDescriptor(BuilderFamilyDeclaration, "account.exchange")
	if err != nil || !found {
		t.Fatalf("Exchange descriptor found=%t err=%v", found, err)
	}
	for _, field := range descriptor.Type.Fields {
		if field.Path != "EnabledProtocolTypes.EnabledProtocolTypesItem" {
			continue
		}
		for _, target := range []Target{payloadTarget("iOS", "system"), payloadTarget("macOS", "user"), {OS: "visionOS", OSVersion: "27.2", Channel: "device", Enrollment: "supervised", Scope: "system", SupervisionKnown: true, Supervised: true}} {
			choice := func(value string) error {
				return ValidateDeclarationChoice(descriptor.Type.PayloadType, field, value, target)
			}
			if choice("Graph") == nil || choice("EWS") != nil || choice("EAS") != nil {
				t.Errorf("%s pre-27.3 Exchange protocol support changed", target.OS)
			}
			target.OSVersion = "27.3"
			if err := choice("Graph"); err != nil {
				t.Errorf("%s 27.3 Graph: %v", target.OS, err)
			}
		}
		return
	}
	t.Fatal("missing Exchange protocol choices")
}
