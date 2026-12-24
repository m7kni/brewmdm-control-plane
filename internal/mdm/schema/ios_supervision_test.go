package schema

import (
	"errors"
	"strings"
	"testing"
)

// iosTargets returns the two iPhone tiers that matter for supervised-only
// refusal: a profile-enrolled phone whose supervision is explicitly known to be
// absent, and a supervised phone. Supervision is never inferred from the
// enrolment route.
func iosTargets() (profileEnrolled, supervised Target) {
	profileEnrolled = Target{OS: "iOS", OSVersion: "27.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "device", Scope: "system", SupervisionKnown: true}
	supervised = profileEnrolled
	supervised.Enrollment, supervised.Supervised = "supervised", true
	return profileEnrolled, supervised
}

// The supervised-only key set is read from the generated support table, never
// listed by hand: every top-level iOS restrictions key the table marks as
// supervised must be refused for the explicitly unsupervised phone, accepted
// for the supervised one, and the refusal must name the offending key.
func TestIOSRestrictionsSupervisedOnlyKeysAreRefusedBeforeSendingAndNamed(t *testing.T) {
	const payload = "com.apple.applicationaccess"
	profileEnrolled, supervised := iosTargets()
	flagged, refused, accepted := 0, 0, 0
	for _, item := range Items {
		if item.Family != FamilyProfile || item.Name != payload || item.Path == "" || strings.Contains(item.Path, ".") {
			continue
		}
		var support *Support
		for index := range item.Support {
			if item.Support[index].OS == "iOS" && item.Support[index].Introduced != "n/a" {
				support = &item.Support[index]
			}
		}
		if support == nil {
			continue
		}
		raw := [][]string{{item.Path}}
		supervisedErr := ValidateRawProfileKeys(payload, raw, supervised)
		if supervisedErr != nil {
			// Another generated axis (removal, version) owns this key's refusal.
			continue
		}
		flaggedKey := support.Supervised != nil && *support.Supervised
		if flaggedKey {
			flagged++
		}
		err := ValidateRawProfileKeys(payload, raw, profileEnrolled)
		if err == nil {
			if flaggedKey {
				t.Fatalf("supervised-only key %s accepted for a profile-enrolled phone", item.Path)
			}
			accepted++
			continue
		}
		refused++
		if !errors.Is(err, ErrSupervisionRequired) {
			t.Fatalf("key %s refusal = %v, want ErrSupervisionRequired", item.Path, err)
		}
		var keyErr *RawKeyError
		if !errors.As(err, &keyErr) || keyErr.Payload != payload || keyErr.Key != item.Path {
			t.Fatalf("key %s refusal = %#v, want a RawKeyError naming payload and key", item.Path, err)
		}
	}
	if flagged < 100 || refused < flagged || accepted == 0 {
		t.Fatalf("generated iOS restrictions table looks wrong: flagged=%d refused=%d accepted=%d", flagged, refused, accepted)
	}
}

// Unknown supervision is a different refusal from known-absent supervision and
// is typed separately, so a profile-enrolled phone is never refused on a guess.
func TestIOSSupervisedKeyUnknownSupervisionIsTypedSeparatelyAndNamed(t *testing.T) {
	profileEnrolled, _ := iosTargets()
	profileEnrolled.SupervisionKnown = false
	err := ValidateRawProfileKeys("com.apple.applicationaccess", [][]string{{"allowAppInstallation"}}, profileEnrolled)
	if !errors.Is(err, ErrKnownSupervisionRequired) || errors.Is(err, ErrSupervisionRequired) {
		t.Fatalf("unknown supervision refusal = %v", err)
	}
	var keyErr *RawKeyError
	if !errors.As(err, &keyErr) || keyErr.Payload != "com.apple.applicationaccess" || keyErr.Key != "allowAppInstallation" {
		t.Fatalf("refusal does not name the key: %#v", err)
	}
}

// Payloads the table marks as supervised at the payload level (Single App
// Mode, Home Screen layout, notifications, global HTTP proxy, lock-screen
// info) are refused whole, and the refusal names the payload type.
func TestIOSSupervisedOnlyPayloadsAreRefusedAndNamed(t *testing.T) {
	profileEnrolled, supervised := iosTargets()
	for _, name := range []string{"com.apple.app.lock", "com.apple.homescreenlayout", "com.apple.notificationsettings", "com.apple.proxy.http.global", "com.apple.shareddeviceconfiguration"} {
		t.Run(name, func(t *testing.T) {
			if err := Validate(FamilyProfile, name, supervised); err != nil {
				t.Fatalf("supervised phone: %v", err)
			}
			err := ValidateRawProfileKeys(name, nil, profileEnrolled)
			if !errors.Is(err, ErrSupervisionRequired) {
				t.Fatalf("profile-enrolled phone: %v, want ErrSupervisionRequired", err)
			}
			var keyErr *RawKeyError
			if !errors.As(err, &keyErr) || keyErr.Payload != name || keyErr.Key != "" {
				t.Fatalf("refusal does not name the payload: %#v", err)
			}
		})
	}
}

// The listed payloads have no DDM equivalent at 27, so each must be a legal
// profile payload on iOS for the legacy route to carry (supervised phone).
func TestIOSListedPayloadsAreLegalProfilePayloads(t *testing.T) {
	_, supervised := iosTargets()
	for _, name := range []string{"com.apple.applicationaccess", "com.apple.domains", "com.apple.app.lock", "com.apple.homescreenlayout", "com.apple.webClip.managed", "com.apple.notificationsettings", "com.apple.proxy.http.global", "com.apple.webcontent-filter", "com.apple.cellular", "com.apple.font", "com.apple.airprint", "com.apple.airplay", "com.apple.shareddeviceconfiguration"} {
		if err := Validate(FamilyProfile, name, supervised); err != nil {
			t.Errorf("%s on supervised iOS 27: %v", name, err)
		}
	}
}
