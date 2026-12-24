package profiles

import (
	"errors"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

// The profile envelope has its own generated User Enrollment availability under
// the TopLevel pseudo-payload (for example PayloadRemovalDisallowed on iOS).
// The payload-key checks never reached it, so only the envelope check refuses
// those keys. Expectations are read from the generated table per platform.
func TestValidatorRefusesUserEnrollmentForbiddenProfileEnvelopeKeys(t *testing.T) {
	validator := fixtureValidator(t)
	required := map[string]bool{"PayloadIdentifier": true, "PayloadUUID": true, "PayloadType": true, "PayloadVersion": true, "PayloadContent": true}
	for _, ue := range []schema.Target{
		{OS: "iOS", OSVersion: "26.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "user", Scope: "system", SupervisionKnown: true},
		{OS: "macOS", OSVersion: "26.0", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "user", Scope: "system", SupervisionKnown: true},
	} {
		t.Run(ue.OS, func(t *testing.T) {
			supervised := ue
			supervised.Enrollment, supervised.Supervised = "supervised", true
			var forbidden, allowed int
			for _, item := range schema.Items {
				if item.Family != schema.FamilyProfile || item.Name != "TopLevel" || item.Path == "" || required[item.Path] {
					continue
				}
				var support *schema.Support
				for index := range item.Support {
					if item.Support[index].OS == ue.OS && item.Support[index].Introduced != "n/a" {
						support = &item.Support[index]
					}
				}
				if support == nil || strings.Contains(item.Path, ".") {
					continue
				}
				refused := support.UserEnrollmentMode == "forbidden"
				if len(support.AllowedEnrollments) > 0 {
					refused = true
					for _, enrollment := range support.AllowedEnrollments {
						refused = refused && enrollment != "user"
					}
					refused = refused || support.UserEnrollmentMode == "forbidden"
				}
				raw, err := plist.Marshal(map[string]any{
					"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.envelope", "PayloadUUID": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
					item.Path:        true,
					"PayloadContent": []any{map[string]any{"PayloadType": "com.apple.applicationaccess", "PayloadVersion": 1, "PayloadIdentifier": "com.example.envelope.restrictions", "PayloadUUID": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}},
				})
				if err != nil {
					t.Fatal(err)
				}
				_, err = validator.Validate(raw, ue)
				if refused {
					forbidden++
					if !errors.Is(err, ErrInvalidProfile) || !errors.Is(err, schema.ErrUserEnrollmentForbidden) {
						t.Fatalf("envelope key %s on User Enrollment = %v, want invalid profile carrying Apple's reason", item.Path, err)
					}
					if _, err := validator.Validate(raw, supervised); errors.Is(err, schema.ErrUserEnrollmentForbidden) {
						t.Fatalf("envelope key %s refused for User Enrollment on a supervised device enrolment: %v", item.Path, err)
					}
					continue
				}
				allowed++
				if err != nil {
					t.Fatalf("envelope key %s allowed by the table but the profile was refused: %v", item.Path, err)
				}
			}
			if allowed == 0 {
				t.Fatalf("no allowed envelope key for %s", ue.OS)
			}
			t.Logf("%s envelope keys: %d forbidden, %d allowed", ue.OS, forbidden, allowed)
			if ue.OS == "iOS" && forbidden == 0 {
				t.Fatal("generated tables list no User Enrollment forbidden envelope key for iOS")
			}
		})
	}
}
