package schema

import (
	"errors"
	"strings"
	"testing"
)

// rawUserEnrollmentForbidden restates Apple's User Enrollment availability from
// the generated support entry alone, so the tests below cannot pass by sharing
// the guard's own predicate.
func rawUserEnrollmentForbidden(support Support) bool {
	if support.UserEnrollmentMode == "forbidden" {
		return true
	}
	for _, enrollment := range support.AllowedEnrollments {
		if enrollment == "user" {
			return false
		}
	}
	return len(support.AllowedEnrollments) > 0
}

func platformSupport(item Item, os string) (Support, bool) {
	for _, support := range item.Support {
		if support.OS == os && support.Introduced != "n/a" {
			return support, true
		}
	}
	return Support{}, false
}

// userEnrollmentTargets are the two platforms that can hold a User Enrollment
// (iPhone and Mac); every table test below runs against both.
func userEnrollmentTargets() []Target {
	return []Target{
		{OS: "iOS", OSVersion: "26.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "user", Scope: "system", SupervisionKnown: true},
		{OS: "macOS", OSVersion: "26.0", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "user", Scope: "system", SupervisionKnown: true},
	}
}

func TestUserEnrollmentRefusalFollowsEveryGeneratedItem(t *testing.T) {
	for _, ue := range userEnrollmentTargets() {
		t.Run(ue.OS, func(t *testing.T) { checkRefusalFollowsEveryGeneratedItem(t, ue) })
	}
}

func checkRefusalFollowsEveryGeneratedItem(t *testing.T, ue Target) {
	device := ue
	device.Enrollment = "device"
	var forbidden, allowed int
	for _, item := range Items {
		support, ok := platformSupport(item, ue.OS)
		if !ok || strings.HasPrefix(item.Path, "response.") {
			continue
		}
		want := rawUserEnrollmentForbidden(support)
		err := item.userEnrollmentRefusal(ue)
		if want != (err != nil) {
			t.Fatalf("%s %s/%s: generated forbidden=%v, refusal=%v", item.Family, item.Name, item.Path, want, err)
		}
		if err != nil {
			forbidden++
			if !errors.Is(err, ErrUserEnrollmentForbidden) || !strings.Contains(err.Error(), "Apple's schema") {
				t.Fatalf("%s %s/%s refusal %q does not carry Apple's reason", item.Family, item.Name, item.Path, err)
			}
		} else {
			allowed++
		}
		// The same item is never refused for a User Enrollment reason on a
		// device enrolment.
		if err := item.userEnrollmentRefusal(device); err != nil {
			t.Fatalf("%s %s/%s refused for a device enrolment: %v", item.Family, item.Name, item.Path, err)
		}
	}
	if forbidden == 0 || allowed == 0 {
		t.Fatalf("generated tables gave forbidden=%d allowed=%d; both must be present", forbidden, allowed)
	}
}

func TestValidateReportsUserEnrollmentBeforeSupervisionForFamilies(t *testing.T) {
	for _, ue := range userEnrollmentTargets() {
		t.Run(ue.OS, func(t *testing.T) { checkUserEnrollmentReportedFirst(t, ue) })
	}
}

func checkUserEnrollmentReportedFirst(t *testing.T, ue Target) {
	for _, family := range []Family{FamilyCommand, FamilyProfile, FamilyDeclaration} {
		var seen int
		for _, item := range Items {
			support, ok := platformSupport(item, ue.OS)
			if !ok || item.Family != family || item.Path != "" || !rawUserEnrollmentForbidden(support) {
				continue
			}
			seen++
			err := Validate(family, item.Name, ue)
			if err == nil {
				t.Fatalf("%s %s accepted for User Enrollment", family, item.Name)
			}
			if !errors.Is(err, ErrUserEnrollmentForbidden) {
				t.Errorf("%s %s refused for %q, want Apple's User Enrollment reason", family, item.Name, err)
			}
		}
		if seen == 0 {
			t.Fatalf("no User Enrollment forbidden %s in the generated tables", family)
		}
	}
}

func TestUserEnrollmentNamedAnchors(t *testing.T) {
	ue := userEnrollmentTargets()[0]
	device := ue
	device.Enrollment = "supervised"
	device.Supervised = true
	for _, name := range []string{"EraseDevice", "ClearPasscode", "RestartDevice", "ShutDownDevice", "EnableLostMode"} {
		err := Validate(FamilyCommand, name, ue)
		if !errors.Is(err, ErrUserEnrollmentForbidden) {
			t.Errorf("%s on User Enrollment = %v, want Apple's User Enrollment refusal", name, err)
		}
		if err := Validate(FamilyCommand, name, device); err != nil && errors.Is(err, ErrUserEnrollmentForbidden) {
			t.Errorf("%s on a supervised device enrolment refused for User Enrollment: %v", name, err)
		}
	}
	for _, name := range []string{"DeviceInformation", "InstalledApplicationList", "ProfileList", "InstallProfile", "DeclarativeManagement", "DeviceLock"} {
		if err := Validate(FamilyCommand, name, ue); err != nil {
			t.Errorf("%s on User Enrollment = %v, want accepted", name, err)
		}
	}
}

func TestUserEnrollmentRefusalMatchesRawKeysAndIgnoresOtherEnrollments(t *testing.T) {
	ue := userEnrollmentTargets()[0]
	device := ue
	device.Enrollment = "device"
	var forbiddenKey, allowedKey string
	for _, item := range Items {
		support, ok := platformSupport(item, ue.OS)
		if !ok || item.Family != FamilyProfile || item.Name != "com.apple.applicationaccess" || item.Path == "" || strings.Contains(item.Path, ".") {
			continue
		}
		if rawUserEnrollmentForbidden(support) {
			forbiddenKey = item.Path
		} else {
			allowedKey = item.Path
		}
	}
	if forbiddenKey == "" || allowedKey == "" {
		t.Fatalf("restriction keys forbidden=%q allowed=%q", forbiddenKey, allowedKey)
	}
	if err := UserEnrollmentRefusal(FamilyProfile, "com.apple.applicationaccess", [][]string{{forbiddenKey}}, ue); !errors.Is(err, ErrUserEnrollmentForbidden) || !strings.Contains(err.Error(), forbiddenKey) {
		t.Fatalf("forbidden restriction key %q = %v", forbiddenKey, err)
	}
	if err := UserEnrollmentRefusal(FamilyProfile, "com.apple.applicationaccess", [][]string{{allowedKey}}, ue); err != nil {
		t.Fatalf("allowed restriction key %q = %v", allowedKey, err)
	}
	if err := UserEnrollmentRefusal(FamilyProfile, "com.apple.applicationaccess", [][]string{{forbiddenKey}}, device); err != nil {
		t.Fatalf("device enrolment refused for a User Enrollment reason: %v", err)
	}
	if err := UserEnrollmentRefusal(FamilyProfile, "com.example.not-apple", nil, ue); err == nil || errors.Is(err, ErrUserEnrollmentForbidden) {
		t.Fatalf("payload absent from the generated tables = %v, want an error that is not Apple's User Enrollment reason", err)
	}
	broken := ue
	broken.Channel = ""
	if err := UserEnrollmentRefusal(FamilyProfile, "com.apple.applicationaccess", nil, broken); err == nil || errors.Is(err, ErrUserEnrollmentForbidden) {
		t.Fatalf("malformed target = %v, want a target error that is not Apple's User Enrollment reason", err)
	}
	// Version and supervision failures pass through unchanged.
	old := ue
	old.OSVersion = "1.0"
	if err := Validate(FamilyCommand, "DeviceInformation", old); err == nil || errors.Is(err, ErrUserEnrollmentForbidden) {
		t.Fatalf("old OS = %v, want a version error that is not Apple's User Enrollment reason", err)
	}
}
