package profiles

import (
	"errors"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

func iosRestrictionsProfile(t *testing.T, restrictions map[string]any) []byte {
	t.Helper()
	payload := map[string]any{"PayloadType": "com.apple.applicationaccess", "PayloadVersion": 1, "PayloadIdentifier": "com.example.ios.restrictions", "PayloadUUID": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}
	for key, value := range restrictions {
		payload[key] = value
	}
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.ios", "PayloadUUID": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		"PayloadContent": []any{payload},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A supervised-only restriction key is refused for a phone whose supervision is
// explicitly absent, before anything is persisted or sent. The error carries
// the key for the 400 body and Apple's generated reason for the diagnosis.
func TestValidatorRefusesSupervisedOnlyIOSKeyForProfileEnrolledPhone(t *testing.T) {
	validator := fixtureValidator(t)
	profileEnrolled := schema.Target{OS: "iOS", OSVersion: "26.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "device", Scope: "system", SupervisionKnown: true}
	supervised := profileEnrolled
	supervised.Enrollment, supervised.Supervised = "supervised", true
	// Key shapes mirror the tenant's Settings Catalog restrictions payloads.
	raw := iosRestrictionsProfile(t, map[string]any{"allowAssistantWhileLocked": false, "allowAppInstallation": false})

	if _, err := validator.Validate(raw, supervised); err != nil {
		t.Fatalf("supervised phone: %v", err)
	}
	_, err := validator.Validate(raw, profileEnrolled)
	if !errors.Is(err, ErrInvalidProfile) || !errors.Is(err, schema.ErrSupervisionRequired) {
		t.Fatalf("profile-enrolled phone = %v, want invalid profile carrying ErrSupervisionRequired", err)
	}
	var refused *ErrSupervisedKey
	if !errors.As(err, &refused) || refused.Payload != "com.apple.applicationaccess" || refused.Key != "allowAppInstallation" {
		t.Fatalf("profile-enrolled phone = %#v, want ErrSupervisedKey naming allowAppInstallation", err)
	}
	if !strings.Contains(err.Error(), "allowAppInstallation") {
		t.Fatalf("message does not name the key: %v", err)
	}
}

func TestValidatorKeepsUnknownSupervisionDistinctForIOSKey(t *testing.T) {
	validator := fixtureValidator(t)
	unknown := schema.Target{OS: "iOS", OSVersion: "26.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "device", Scope: "system"}
	_, err := validator.Validate(iosRestrictionsProfile(t, map[string]any{"allowAppInstallation": false}), unknown)
	var refused *ErrSupervisedKey
	if !errors.Is(err, schema.ErrKnownSupervisionRequired) || errors.Is(err, schema.ErrSupervisionRequired) || !errors.As(err, &refused) || refused.Key != "allowAppInstallation" {
		t.Fatalf("unknown supervision = %v", err)
	}
}

// Keys that are not supervised-only stay usable on a profile-enrolled phone,
// so the refusal is the table's verdict, not a blanket enrolment-route rule.
func TestValidatorAcceptsUnsupervisedIOSKeyForProfileEnrolledPhone(t *testing.T) {
	validator := fixtureValidator(t)
	profileEnrolled := schema.Target{OS: "iOS", OSVersion: "26.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "device", Scope: "system", SupervisionKnown: true}
	if _, err := validator.Validate(iosRestrictionsProfile(t, map[string]any{"allowAssistantWhileLocked": false}), profileEnrolled); err != nil {
		t.Fatalf("unsupervised-capable key refused: %v", err)
	}
}

// A payload the table marks supervised as a whole (Single App Mode) is refused
// by payload type for the same phone.
func TestValidatorRefusesSupervisedOnlyIOSPayloadForProfileEnrolledPhone(t *testing.T) {
	validator := fixtureValidator(t)
	profileEnrolled := schema.Target{OS: "iOS", OSVersion: "26.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "device", Scope: "system", SupervisionKnown: true}
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.ios", "PayloadUUID": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		"PayloadContent": []any{map[string]any{"PayloadType": "com.apple.app.lock", "PayloadVersion": 1, "PayloadIdentifier": "com.example.ios.lock", "PayloadUUID": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "App": map[string]any{"Identifier": "com.example.app"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = validator.Validate(raw, profileEnrolled)
	var refused *ErrSupervisedKey
	if !errors.Is(err, schema.ErrSupervisionRequired) || !errors.As(err, &refused) || refused.Payload != "com.apple.app.lock" || refused.Key != "" {
		t.Fatalf("Single App Mode on profile-enrolled phone = %v", err)
	}
}

// Two supervised-only keys in one payload always name the same key: the raw
// key paths are sorted, so the refusal does not follow map iteration order.
func TestValidatorNamesTheSameSupervisedKeyOnEverySave(t *testing.T) {
	validator := fixtureValidator(t)
	profileEnrolled := schema.Target{OS: "iOS", OSVersion: "26.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "device", Scope: "system", SupervisionKnown: true}
	raw := iosRestrictionsProfile(t, map[string]any{"allowAppInstallation": false, "allowAccountModification": false, "allowAirDrop": false, "allowAssistantWhileLocked": false})
	for attempt := 0; attempt < 64; attempt++ {
		_, err := validator.Validate(raw, profileEnrolled)
		var refused *ErrSupervisedKey
		if !errors.As(err, &refused) || refused.Key != "allowAccountModification" {
			t.Fatalf("attempt %d = %v, want ErrSupervisedKey naming allowAccountModification", attempt, err)
		}
	}
}
