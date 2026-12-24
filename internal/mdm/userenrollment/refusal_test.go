package userenrollment

import (
	"errors"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// userEnrollmentForbidden restates Apple's User Enrollment availability from the
// generated support entry alone, so the guard cannot pass by sharing its own
// predicate.
func userEnrollmentForbidden(support schema.Support) bool {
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

// Every command in the generated tables is checked against a User Enrollment
// target on both platforms that can hold one: a forbidden command is refused
// with Apple's reason, and no other command is refused for that reason.
func TestCommandRefusalFollowsEveryGeneratedCommand(t *testing.T) {
	targets := []schema.Target{
		{OS: "iOS", OSVersion: "27.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "user", Scope: "system", SupervisionKnown: true, Supervised: true, ADE: true},
		{OS: "macOS", OSVersion: "27.0", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "user", Scope: "system", SupervisionKnown: true, Supervised: true, ADE: true},
	}
	for _, target := range targets {
		t.Run(target.OS, func(t *testing.T) {
			var forbidden, allowed int
			for _, item := range schema.Items {
				if item.Family != schema.FamilyCommand || item.Path != "" {
					continue
				}
				var support schema.Support
				var supported bool
				for _, candidate := range item.Support {
					if candidate.OS == target.OS && candidate.Introduced != "n/a" {
						support, supported = candidate, true
					}
				}
				if !supported {
					continue
				}
				err := CommandRefusal(item.Name, target)
				if userEnrollmentForbidden(support) {
					forbidden++
					if !errors.Is(err, ErrRefused) || !errors.Is(err, schema.ErrUserEnrollmentForbidden) || !strings.Contains(err.Error(), "Apple's schema") {
						t.Fatalf("%s was not refused with Apple's User Enrollment reason: %v", item.Name, err)
					}
					continue
				}
				allowed++
				if errors.Is(err, schema.ErrUserEnrollmentForbidden) {
					t.Fatalf("%s is allowed for User Enrollment but was refused for that reason: %v", item.Name, err)
				}
				// The same command is never refused on a device enrolment.
				device := target
				device.Enrollment = "device"
				if err := CommandRefusal(item.Name, device); err != nil {
					t.Fatalf("%s refused for a device enrolment: %v", item.Name, err)
				}
			}
			if forbidden == 0 || allowed == 0 {
				t.Fatalf("generated tables gave forbidden=%d allowed=%d", forbidden, allowed)
			}
		})
	}
	// A command the tables do not know is not delivered to a personal device.
	if err := CommandRefusal("NotACommand", targets[0]); !errors.Is(err, ErrRefused) {
		t.Fatalf("an unknown command reached a User Enrollment: %v", err)
	}
}
