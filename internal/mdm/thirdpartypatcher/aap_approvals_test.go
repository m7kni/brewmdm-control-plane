package thirdpartypatcher

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// appAutoPatchPayloads validates a rendered profile as delivery does, and
// returns its preferences and the approvals that travel with them.
func appAutoPatchPayloads(t *testing.T, profile Profile, err error) (map[string]any, []map[string]any) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(16 << 20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validator.Validate(profile.Raw, schema.Target{OS: "macOS", OSVersion: "14.0", Channel: "device", Enrollment: "device", Scope: "system"}); err != nil {
		t.Fatalf("a Mac's delivery refuses the profile: %v", err)
	}
	var outer struct{ PayloadContent []map[string]any }
	if err := plist.Unmarshal(profile.Raw, &outer); err != nil || len(outer.PayloadContent) == 0 {
		t.Fatalf("payloads = %d, %v", len(outer.PayloadContent), err)
	}
	return outer.PayloadContent[0], outer.PayloadContent[1:]
}

// The approvals are the same before and after the title starts, so replacing
// one profile with the other takes none away.
func TestAppAutoPatchProfilesCarryTheSameApprovals(t *testing.T) {
	t.Parallel()
	limits, err := LoadLimits()
	if err != nil {
		t.Fatal(err)
	}
	ignoring, err := renderAppAutoPatchProfile(true, AppAutoPatchSettings{}, true, limits)
	preferences, approvals := appAutoPatchPayloads(t, ignoring, err)
	updating, err := renderAppAutoPatchTitleProfile(true, AppAutoPatchSettings{}, []string{"example"}, limits)
	if _, after := appAutoPatchPayloads(t, updating, err); !reflect.DeepEqual(approvals, after) {
		t.Fatalf("the approvals change when the title starts: %+v, %+v", approvals, after)
	}
	identifiers, uuids := []any{preferences["PayloadIdentifier"]}, []any{preferences["PayloadUUID"]}
	granted := map[string]any{}
	for _, payload := range approvals {
		if slices.Contains(identifiers, payload["PayloadIdentifier"]) || slices.Contains(uuids, payload["PayloadUUID"]) {
			t.Fatalf("two payloads share an identity: %+v", payload)
		}
		identifiers, uuids = append(identifiers, payload["PayloadIdentifier"]), append(uuids, payload["PayloadUUID"])
		for key, value := range payload {
			if !strings.HasPrefix(key, "Payload") {
				granted[payload["PayloadType"].(string)+"/"+key] = value
			}
		}
	}
	notices := func(bundle string, alertType uint64, badges bool) map[string]any {
		return map[string]any{"BundleIdentifier": bundle, "NotificationsEnabled": true, "AlertType": alertType, "BadgesEnabled": badges,
			"SoundsEnabled": true, "CriticalAlertEnabled": false, "ShowInLockScreen": true, "ShowInNotificationCenter": true}
	}
	// Everything granted, and nothing else: any other key fails here, and so does
	// a background rule without the team, which would approve any signer.
	want := map[string]any{
		"com.apple.servicemanagement/Rules": []any{
			map[string]any{"RuleType": "Label", "RuleValue": "xyz.techitout.appAutoPatch.roothelper", "TeamIdentifier": "VRP7YQ5V7J"},
			map[string]any{"RuleType": "Label", "RuleValue": "xyz.techitout.appAutoPatch.login", "TeamIdentifier": "VRP7YQ5V7J"},
		},
		"com.apple.TCC.configuration-profile-policy/Services": map[string]any{"SystemPolicyAppBundles": []any{map[string]any{
			"Identifier": "xyz.techitout.appAutoPatch.roothelper", "IdentifierType": "bundleID", "Allowed": true,
			"CodeRequirement": `identifier "xyz.techitout.appAutoPatch.roothelper" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = "VRP7YQ5V7J"`,
		}}},
		"com.apple.notificationsettings/NotificationSettings": []any{
			notices("xyz.techitout.appAutoPatch", 1, true), notices("xyz.techitout.appAutoPatch-persistent", 2, false),
		},
	}
	if !reflect.DeepEqual(granted, want) {
		t.Fatalf("approvals = %#v\nwant %#v", granted, want)
	}
}
