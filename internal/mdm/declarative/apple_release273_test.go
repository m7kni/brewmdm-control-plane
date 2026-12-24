package declarative

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

func TestAppleRelease273BatteryAssignmentAndSubscription(t *testing.T) {
	t.Parallel()
	const battery = "com.apple.configuration.battery.settings"
	const shipMode = "device.power.battery-ship-mode"
	const passcode = "passcode.is-present"
	caps := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.battery.settings","com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["passcode.is-present","device.power.battery-ship-mode"]}}`))
	rows := []mdmdb.GetMDMDeclarativeManifestRow{{DeclarationClass: "configuration", DeclarationType: battery, Payload: []byte(`{"ShipMode":"shippable"}`)}}
	for _, tc := range []struct {
		name, version, build, enrolment string
		shared, eligible                bool
	}{
		{"older release", "27.2", "24C100", "supervised", false, false},
		{"version alone", "27.3", "", "supervised", false, true},
		{"later release", "27.4", "", "supervised", false, true},
		{"unknown build", "27.3", "unknown", "supervised", false, true},
		{"not supervised", "27.3", "24C100", "device", false, false},
		{"shared iPad", "27.3", "24C100", "supervised", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := iosTarget(tc.version, tc.enrolment)
			target.BuildVersion, target.SharedIPad = tc.build, tc.shared
			if tc.shared {
				target.ModelFamily = "iPad"
			}
			got, err := EligibleManifestRows(rows, caps, target)
			if err != nil || (len(got) == 1) != tc.eligible {
				t.Fatalf("manifest contains %d battery rows, err=%v; want eligible=%v", len(got), err, tc.eligible)
			}
			payload, err := BuildStatusSubscriptionPayload(caps, target)
			if err != nil {
				t.Fatal(err)
			}
			names := subscribedNames(t, payload)
			if !slices.Contains(names, passcode) || slices.Contains(names, shipMode) != tc.eligible {
				t.Fatalf("passcode or battery subscription mismatch: %v", names)
			}
		})
	}
}

func TestAppleTelevisionWatchAndVisionKeepTheirReleaseDDMContracts(t *testing.T) {
	t.Parallel()
	const battery = "com.apple.configuration.battery.settings"
	const model = "device.model.family"
	caps := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.battery.settings","com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["device.model.family","device.power.battery-ship-mode"]}}`))
	rows := []mdmdb.GetMDMDeclarativeManifestRow{{DeclarationClass: "configuration", DeclarationType: battery, Payload: []byte(`{"ShipMode":"shippable"}`)}}
	for _, target := range []schema.Target{
		tvTarget("27.3", "supervised"),
		watchTarget("27.3", "supervised"),
		visionTarget("27.3", "supervised"),
	} {
		for _, build := range []string{"", "24C100", "24N100"} {
			target.BuildVersion = build
			got, err := EligibleManifestRows(rows, caps, target)
			if err != nil || len(got) != 0 {
				t.Errorf("%s/%q: iOS declaration leaked: %v, %v", target.OS, build, got, err)
			}
			payload, err := BuildStatusSubscriptionPayload(caps, target)
			if err != nil {
				t.Fatal(err)
			}
			if names := subscribedNames(t, payload); !slices.Equal(names, []string{model}) {
				t.Errorf("%s/%q subscription = %v, want %s only", target.OS, build, names, model)
			}
		}
	}
}

func TestAppleRelease273ShipModeStatusValues(t *testing.T) {
	t.Parallel()
	const name = "device.power.battery-ship-mode"
	for _, value := range []string{`"normal"`, `"preparing"`, `"shippable"`, `"reverting"`, `"error"`, `"not-applicable"`, `"unexpected"`, `true`, `null`} {
		projection, err := ProjectStatusReport([]byte(`{"StatusItems":{"device":{"power":{"battery-ship-mode":` + value + `}}}}`))
		if err != nil {
			t.Fatal(err)
		}
		valid := value != `"unexpected"` && value != `true` && value != `null`
		if valid && (len(projection.Facts) != 1 || projection.Facts[0].Path != name || string(projection.Facts[0].Value) != value) {
			t.Errorf("%s was not projected: %+v", value, projection)
		}
		if !valid && (len(projection.Facts) != 0 || !slices.Contains(projection.DeletedPaths, name)) {
			t.Errorf("%s did not invalidate the current observation: %+v", value, projection)
		}
	}
}

func TestAppleRelease273SiriSharedIPadScopes(t *testing.T) {
	t.Parallel()
	const kind = "com.apple.configuration.siri.settings"
	system := iosTarget("27.3", "supervised")
	system.ModelFamily, system.SharedIPad = "iPad", true
	user := system
	user.Scope, user.Channel = "user", "user"
	release := system
	release.OSVersion, release.BuildVersion = "27.2", ""
	if schema.Validate(schema.FamilyDeclaration, kind, system) != nil || schema.Validate(schema.FamilyDeclaration, kind, release) == nil {
		t.Fatal("27.3 root scope did not diverge from 27.2 for Shared iPad system")
	}
	for _, key := range []string{"Enabled", "AllowUserGeneratedContent", "AllowWhileLocked", "ForceProfanityFilter", "ForceReduceSensitiveContent"} {
		if err := schema.ValidateDeclarationKey(kind, key, user); err != nil {
			t.Errorf("Shared iPad user refused %s: %v", key, err)
		}
		if schema.ValidateDeclarationKey(kind, key, system) == nil {
			t.Errorf("Shared iPad system admitted user-only %s", key)
		}
	}
	for _, key := range []string{"AllowSiriAI", "AllowAutomaticNotes", "AllowLiveRewind"} {
		if schema.ValidateDeclarationKey(kind, key, user) == nil || schema.ValidateDeclarationKey(kind, key, system) == nil {
			t.Errorf("Shared iPad admitted excluded %s", key)
		}
	}
}

func TestAppleRelease273SiriAuthoringAndDelivery(t *testing.T) {
	t.Parallel()
	const kind = "com.apple.configuration.siri.settings"
	target := iosTarget("27.3", "supervised")
	if err := validateSave("configuration", kind, "com.example.siri", mustPayload(t, `{"Enabled":false}`), target, false); err != nil {
		t.Fatal(err)
	}
	if err := validateSave("configuration", kind, "com.example.siri", mustPayload(t, `{"Enabled":"false"}`), target, false); err == nil || !strings.Contains(err.Error(), "payload-value-type") {
		t.Errorf("Siri accepted a string in place of a boolean: %v", err)
	}
	for _, raw := range []string{`{"AllowAutomaticNotes":false}`, `{"AllowLiveRewind":true}`} {
		var payload map[string]any
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			t.Fatal(err)
		}
		for _, version := range []string{"27.2", "27.3", "27.4"} {
			target := iosTarget(version, "supervised")
			if err := validateSave("configuration", kind, "com.example.siri", payload, target, false); err == nil {
				t.Errorf("%s accepted %s", version, raw)
			}
			if allowed, err := payloadSupported(kind, payload, target); err != nil || allowed {
				t.Errorf("%s delivery of %s: allowed=%v err=%v", version, raw, allowed, err)
			}
		}
	}
}

func TestAppleRelease273ExchangePreferenceOrder(t *testing.T) {
	t.Parallel()
	const kind = "com.apple.configuration.account.exchange"
	caps := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.account.exchange"]}}}`))
	for _, tc := range []struct {
		version, raw string
		want         bool
	}{
		{"27.2", `{"EnabledProtocolTypes":["EWS","EAS"]}`, true},
		{"27.2", `{"EnabledProtocolTypes":["EWS","Graph"]}`, false},
		{"27.3", `{"EnabledProtocolTypes":["EWS","Graph","EAS"]}`, true},
		{"27.4", `{"EnabledProtocolTypes":["Graph","EWS"]}`, true},
	} {
		target := iosTarget(tc.version, "supervised")
		err := validateSave("configuration", kind, "com.example.exchange", mustPayload(t, tc.raw), target, false)
		if (err == nil) != tc.want {
			t.Errorf("%s authoring %s: %v", tc.version, tc.raw, err)
		}
		rows, err := EligibleManifestRows([]mdmdb.GetMDMDeclarativeManifestRow{{DeclarationClass: "configuration", DeclarationType: kind, Identifier: "com.example.exchange", Payload: []byte(tc.raw)}}, caps, target)
		if err != nil || (len(rows) == 1) != tc.want || len(rows) == 1 && string(rows[0].Payload) != tc.raw {
			t.Errorf("%s delivery %s: %v, %v", tc.version, tc.raw, rows, err)
		}
	}
}

func TestExtensibleSSOReleasePlatformRequirements(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		option                string
		allowedWithSharedKeys bool
	}{
		{`"AuthenticationMethod":"OpenID"`, true},
		{`"UserCreation":{"NewUserAuthenticationMethods":["Password","OpenID"]}`, true},
		{`"UserCreation":{"EnableRegistrationDuringSetup":true}`, true},
		{`"UserCreation":{"NewUserAuthorizationMode":"Temporary"}`, true},
		{`"UserCreation":{"EnableAtLogin":true}`, true},
		{`"Authorization":{"EnableIdentityProviderAccounts":true}`, true},
		{`"AuthenticationMethod":"Password","Policies":{"FileVault":["RequireTouchID"]}`, true},
		{`"AuthenticationMethod":"UserSecureEnclaveKey","Policies":{"Login":["RequireTouchIDOrWatch"]}`, true},
		{`"AuthenticationMethod":"Password","Policies":{"Unlock":["RequireTouchIDOrWatch"]}`, true},
		{`"AuthenticationMethod":"SmartCard","Policies":{"Login":["RequireTouchID"]}`, false},
	} {
		for _, version := range []string{"27.2", "27.3", "27.4"} {
			for _, shared := range []string{"false", "true"} {
				payload := mustPayload(t, `{"ExtensionComposedIdentifier":"com.example.app.sso-extension (ABCD1234)","Type":"Redirect","URLs":["https://login.example.invalid/"],"PlatformSSO":{"UseSharedDeviceKeys":`+shared+`,`+tc.option+`}}`)
				target := macTarget(version, "supervised")
				want := version == "27.2" || shared == "true" && tc.allowedWithSharedKeys
				err := validateSave("configuration", extensibleSSOType, "com.example.platform", payload, target, false)
				if (err == nil) != want {
					t.Errorf("%s shared=%s %s authoring: %v, want allowed=%v", version, shared, tc.option, err, want)
				}
				if got, err := payloadSupported(extensibleSSOType, payload, target); err != nil || got != want {
					t.Errorf("%s shared=%s %s delivery: %v, %v, want %v", version, shared, tc.option, got, err, want)
				}
			}
		}
	}
}

func TestExtensibleSSOReleaseManifestWithholdsDuplicateAndActivation(t *testing.T) {
	t.Parallel()
	caps := ParseClientCapabilities([]byte(`{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.extensible-sso"],"activations":["com.apple.activation.simple"]}}}`))
	payload := []byte(`{"ExtensionComposedIdentifier":"com.example.app.sso-extension (ABCD1234)","Type":"Redirect","URLs":["https://login.example.invalid/"],"PlatformSSO":{"AuthenticationMethod":"Password"}}`)
	rows := []mdmdb.GetMDMDeclarativeManifestRow{
		{Identifier: "first", DeclarationClass: "configuration", DeclarationType: extensibleSSOType, Payload: payload},
		{Identifier: "second", DeclarationClass: "configuration", DeclarationType: extensibleSSOType, Payload: payload},
		{Identifier: "second.activation", DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Payload: []byte(`{"StandardConfigurations":["second"]}`)},
	}
	for version, want := range map[string]int{"27.2": 3, "27.3": 1} {
		got, err := EligibleManifestRows(rows, caps, macTarget(version, "supervised"))
		if err != nil || len(got) != want || got[0].Identifier != "first" {
			t.Errorf("%s duplicate Platform SSO filtering: %v, %v", version, got, err)
		}
	}
}
