package inventory

import (
	"encoding/json"
	"errors"
	"fmt"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"testing"

	"github.com/micromdm/plist"
)

func TestProjectFirewallClosedInventory(t *testing.T) {
	target := mdmschema.Target{OS: "macOS", OSVersion: "27.0", Channel: "device", Enrollment: "device", Scope: "system"}
	project := func(value any, target mdmschema.Target) *statusfacts.FirewallFact {
		t.Helper()
		raw, err := plist.Marshal(map[string]any{"SecurityInfo": map[string]any{"FirewallSettings": value, "FDE_PersonalRecoveryKeyCMS": []byte("excluded")}})
		if err != nil {
			t.Fatal(err)
		}
		facts, err := ProjectForTarget("SecurityInfo", raw, target)
		if err != nil {
			t.Fatal(err)
		}
		for _, fact := range facts {
			if fact.Path == statusfacts.FirewallInventoryPath {
				encoded, _ := json.Marshal(fact.Value)
				decoded, err := statusfacts.DecodeFirewall(encoded)
				if err != nil {
					t.Fatal(err)
				}
				return &decoded
			}
		}
		return nil
	}
	valid := project(map[string]any{"FirewallEnabled": false, "StealthMode": true, "Applications": []any{map[string]any{"Allowed": false, "BundleID": "example", "Name": "Example", "ignored": "excluded"}}, "LoggingOption": "brief", "ignored": "excluded"}, target)
	if valid == nil || valid.State != "reported" || valid.Settings.FirewallEnabled == nil || *valid.Settings.FirewallEnabled || valid.Settings.BlockAllIncoming != nil || valid.Settings.StealthMode == nil || !*valid.Settings.StealthMode {
		t.Fatal("false/missing/true inventory distinctions lost")
	}
	oversized := make([]any, 257)
	for index := range oversized {
		oversized[index] = map[string]any{"Allowed": true}
	}
	for _, value := range []any{"bad", map[string]any{"FirewallEnabled": "true"}, map[string]any{"LoggingOption": "unknown"}, map[string]any{"Applications": []any{"invalid"}}, map[string]any{"Applications": oversized}} {
		result := project(value, target)
		if result == nil || result.State != "invalid" || result.Settings != nil {
			t.Fatal("malformed inventory retained usable settings", value, result)
		}
	}
	empty := project(map[string]any{}, target)
	if empty == nil || empty.Settings == nil || empty.Settings.FirewallEnabled != nil {
		t.Fatal("empty dictionary invented false")
	}
	for _, change := range []func(*mdmschema.Target){func(v *mdmschema.Target) { v.OS = "iOS" }, func(v *mdmschema.Target) { v.Channel = "user"; v.Scope = "user" }, func(v *mdmschema.Target) { v.OSVersion = "10.11" }} {
		wrong := target
		change(&wrong)
		if project(map[string]any{"FirewallEnabled": true}, wrong) != nil {
			t.Fatal("unsupported target manufactured firewall")
		}
	}
	user := target
	user.Enrollment = "user"
	if result := project(map[string]any{"Applications": []any{}}, user); result == nil || result.State != "invalid" {
		t.Fatal("user enrollment Applications published")
	}
	old := target
	old.OSVersion = "11.0"
	if result := project(map[string]any{"LoggingEnabled": true}, old); result == nil || result.State != "invalid" {
		t.Fatal("unsupported logging published")
	}
	raw, _ := plist.Marshal(map[string]any{"SecurityInfo": map[string]any{"FDE_Enabled": true}})
	facts, err := ProjectForTarget("SecurityInfo", raw, target)
	if err != nil || len(facts) != 1 || facts[0].Path == statusfacts.FirewallInventoryPath {
		t.Fatal("missing firewall retained a projection")
	}
}

func TestProjectAcceptsOnlyAllowlistedSecurityFacts(t *testing.T) {
	raw, err := plist.Marshal(map[string]any{
		"SecurityInfo": map[string]any{
			"FDE_Enabled": true,
			"BootstrapTokenRequiredForSoftwareUpdate": true,
			"FDE_PersonalRecoveryKeyCMS":              []byte("must-never-project"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	facts, err := Project("SecurityInfo", raw)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"SecurityInfo/SecurityInfo/FDE_Enabled":                             true,
		"SecurityInfo/SecurityInfo/BootstrapTokenRequiredForSoftwareUpdate": true,
	}
	if len(facts) != len(want) {
		t.Fatalf("facts = %#v, want only %#v", facts, want)
	}
	for _, fact := range facts {
		if got, ok := want[fact.Path]; !ok || got != fact.Value {
			t.Errorf("unexpected fact %#v", fact)
		}
	}
}

// IsRecoveryLockEnabled is the device's own Recovery Lock report; the lock
// state read model consumes it. Absent or non-boolean values are not invented.
func TestProjectStoresReportedRecoveryLockState(t *testing.T) {
	for _, reported := range []bool{true, false} {
		raw, err := plist.Marshal(map[string]any{"SecurityInfo": map[string]any{"IsRecoveryLockEnabled": reported}})
		if err != nil {
			t.Fatal(err)
		}
		facts, err := Project("SecurityInfo", raw)
		if err != nil {
			t.Fatal(err)
		}
		if len(facts) != 1 || facts[0].Path != "SecurityInfo/SecurityInfo/IsRecoveryLockEnabled" || facts[0].Value != reported {
			t.Fatalf("reported %v projected %#v", reported, facts)
		}
	}
	raw, err := plist.Marshal(map[string]any{"SecurityInfo": map[string]any{"FDE_Enabled": true}})
	if err != nil {
		t.Fatal(err)
	}
	facts, err := Project("SecurityInfo", raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, fact := range facts {
		if fact.Path == "SecurityInfo/SecurityInfo/IsRecoveryLockEnabled" {
			t.Fatal("an unreported Recovery Lock state was projected")
		}
	}
}

func TestProjectPreservesProfileListPathsWithoutProfileBytes(t *testing.T) {
	raw, err := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{
		"PayloadIdentifier": "app.brewmdm.example",
		"PayloadUUID":       "00000000-0000-0000-0000-000000000001",
		"PayloadContent": []any{map[string]any{
			"PayloadType":       "com.apple.mdm",
			"PayloadIdentifier": "app.brewmdm.example.payload",
		}},
		"SignerCertificates": []any{[]byte("certificate")},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	facts, err := Project("ProfileList", raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, fact := range facts {
		if fact.Path == "ProfileList/ProfileList/0/SignerCertificates" {
			t.Fatal("certificate material entered inventory facts")
		}
	}
	if !contains(facts, "ProfileList/ProfileList/0/PayloadContent/0/PayloadType", "com.apple.mdm") {
		t.Fatalf("profile payload type missing from %#v", facts)
	}
}

func TestProjectDoesNotRetainDeviceInformationIdentifiers(t *testing.T) {
	raw, err := plist.Marshal(map[string]any{"QueryResponses": map[string]any{
		"UDID": "device-channel-identifier", "SerialNumber": "hardware-serial", "Model": "Mac14,2", "OSVersion": "14.4",
	}})
	if err != nil {
		t.Fatal(err)
	}
	facts, err := Project("DeviceInformation", raw)
	if err != nil {
		t.Fatal(err)
	}
	if contains(facts, "DeviceInformation/QueryResponses/UDID", "device-channel-identifier") || contains(facts, "DeviceInformation/QueryResponses/SerialNumber", "hardware-serial") {
		t.Fatalf("device identifiers entered facts: %#v", facts)
	}
	if !contains(facts, "DeviceInformation/QueryResponses/Model", "Mac14,2") {
		t.Fatalf("safe device model absent from facts: %#v", facts)
	}
}

func contains(facts []Fact, path string, value any) bool {
	for _, fact := range facts {
		if fact.Path == path && fact.Value == value {
			return true
		}
	}
	return false
}

func TestApplicationInstalledRequiresExactBundleAndVersion(t *testing.T) {
	raw, err := plist.Marshal(map[string]any{"InstalledApplicationList": []any{map[string]any{"Identifier": "app.brewmdm.daemon", "ShortVersion": "1.2.3"}}})
	if err != nil {
		t.Fatal(err)
	}
	if !ApplicationInstalled(raw, "app.brewmdm.daemon", "1.2.3") {
		t.Fatal("exact application was not detected")
	}
	if ApplicationInstalled(raw, "app.brewmdm.daemon", "1.2.4") || ApplicationInstalled(raw, "other", "1.2.3") {
		t.Fatal("non-exact application was accepted")
	}
}

func TestApplicationInstalledRejectsAnInstallStillInProgress(t *testing.T) {
	for _, test := range []struct {
		name       string
		installing any
		want       bool
	}{
		{"installing", true, false},
		{"malformed", "false", false},
		{"finished", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw, err := plist.Marshal(map[string]any{"InstalledApplicationList": []any{map[string]any{
				"Identifier": "app.brewmdm.daemon", "ShortVersion": "1.2.3", "Installing": test.installing,
			}}})
			if err != nil {
				t.Fatal(err)
			}
			if got := ApplicationInstalled(raw, "app.brewmdm.daemon", "1.2.3"); got != test.want {
				t.Fatalf("ApplicationInstalled = %v, want %v", got, test.want)
			}
		})
	}
}

func TestProjectProfileListDistinguishesObservedEmptyFromUnavailable(t *testing.T) {
	empty, err := plist.Marshal(map[string]any{"ProfileList": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	facts, err := Project("ProfileList", empty)
	if err != nil || !contains(facts, "ProfileList/_observedCount", 0) {
		t.Fatalf("empty ProfileList = %#v, %v", facts, err)
	}
	for _, raw := range []map[string]any{{}, {"ProfileList": "not-an-array"}} {
		body, marshalErr := plist.Marshal(raw)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		if _, err := Project("ProfileList", body); !errors.Is(err, ErrUnsupportedQuery) {
			t.Fatalf("malformed ProfileList error = %v, want unsupported", err)
		}
	}
}

// An iPhone or iPad reports its passcode state in SecurityInfo. The three keys
// are projected only where Apple's schema offers them for the target: User
// Enrollment keeps PasscodeCompliant and drops the two keys Apple says do not
// apply there, and a Mac (where Apple lists none of them) gets none.
func TestProjectIOSSecurityInfoPasscodeFactsFollowTheTarget(t *testing.T) {
	const (
		present     = "SecurityInfo/SecurityInfo/PasscodePresent"
		compliant   = "SecurityInfo/SecurityInfo/PasscodeCompliant"
		withProfile = "SecurityInfo/SecurityInfo/PasscodeCompliantWithProfiles"
	)
	project := func(target mdmschema.Target, values map[string]any) map[string]any {
		t.Helper()
		raw, err := plist.Marshal(map[string]any{"SecurityInfo": values})
		if err != nil {
			t.Fatal(err)
		}
		facts, err := ProjectForTarget("SecurityInfo", raw, target)
		if err != nil {
			t.Fatal(err)
		}
		observed := map[string]any{}
		for _, fact := range facts {
			observed[fact.Path] = fact.Value
		}
		return observed
	}
	reported := map[string]any{"PasscodePresent": false, "PasscodeCompliant": true, "PasscodeCompliantWithProfiles": true, "PasscodeLockGracePeriod": 0}
	device := iosInventoryTarget()
	got := project(device, reported)
	want := map[string]any{present: false, compliant: true, withProfile: true}
	if len(got) != len(want) {
		t.Fatalf("device enrolment facts = %#v, want %#v", got, want)
	}
	for path, value := range want {
		if got[path] != value {
			t.Fatalf("device enrolment %s = %#v, want %#v", path, got[path], value)
		}
	}
	user := device
	user.Enrollment, user.Supervised = "user", false
	got = project(user, reported)
	if len(got) != 1 || got[compliant] != true {
		t.Fatalf("User Enrollment facts = %#v, want only PasscodeCompliant", got)
	}
	// A value of the wrong type is kept as reported, so posture reads it as an
	// unreadable observation rather than as no report at all.
	got = project(device, map[string]any{"PasscodePresent": "yes"})
	if len(got) != 1 || got[present] != "yes" {
		t.Fatalf("malformed passcode report = %#v", got)
	}
	mac := mdmschema.Target{OS: "macOS", OSVersion: "27.0", Platform: "macos", Channel: "device", Enrollment: "device", Scope: "system"}
	for path := range project(mac, reported) {
		if path == present || path == compliant || path == withProfile {
			t.Fatalf("a Mac projected %s", path)
		}
	}
	// The generic projection, which has no authentic target, never carries them.
	raw, err := plist.Marshal(map[string]any{"SecurityInfo": reported})
	if err != nil {
		t.Fatal(err)
	}
	facts, err := Project("SecurityInfo", raw)
	if err != nil || len(facts) != 0 {
		t.Fatalf("untargeted projection = %#v, %v", facts, err)
	}
}

// Apple's UserList response names the mobile-account flag MobileAccount, and a
// Shared iPad adds per-user sync and storage facts the console and the Shared
// iPad user commands read.
func TestProjectUserListKeepsAppleMacAndSharedIPadKeys(t *testing.T) {
	raw, err := plist.Marshal(map[string]any{"Users": []any{
		map[string]any{"UserName": "student@school.example", "IsLoggedIn": true, "HasDataToSync": false, "DataQuota": 4294967296, "DataUsed": 1048576, "PasswordHint": "excluded"},
		map[string]any{"UserName": "lab", "FullName": "Lab User", "UID": 501, "IsLoggedIn": false, "MobileAccount": true, "HasSecureToken": true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	facts, err := Project("UserList", raw)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, fact := range facts {
		got[fact.Path] = fmt.Sprint(fact.Value)
	}
	want := map[string]string{
		"UserList/Users/0/UserName": "student@school.example", "UserList/Users/0/IsLoggedIn": "true",
		"UserList/Users/0/HasDataToSync": "false", "UserList/Users/0/DataQuota": "4294967296", "UserList/Users/0/DataUsed": "1048576",
		"UserList/Users/1/UserName": "lab", "UserList/Users/1/FullName": "Lab User", "UserList/Users/1/UID": "501",
		"UserList/Users/1/IsLoggedIn": "false", "UserList/Users/1/MobileAccount": "true", "UserList/Users/1/HasSecureToken": "true",
	}
	if len(got) != len(want) {
		t.Fatalf("facts=%v want %v", got, want)
	}
	for path, value := range want {
		if got[path] != value {
			t.Fatalf("%s=%q want %q (all %v)", path, got[path], value, got)
		}
	}
}
