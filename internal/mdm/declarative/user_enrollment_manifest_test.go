package declarative

import (
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

func declarationClass(declarationType string) string {
	for _, class := range []string{"configuration", "activation", "asset", "management"} {
		if strings.HasPrefix(declarationType, "com.apple."+class+".") {
			return class
		}
	}
	return ""
}

// Every declaration Apple's generated tables mark unavailable for User
// Enrollment is withheld from the manifest of a User Enrollment device, on both
// platforms that can hold one, even when the client advertises support for it.
func TestUserEnrollmentManifestWithholdsEveryForbiddenDeclaration(t *testing.T) {
	t.Parallel()
	for _, target := range []schema.Target{
		{OS: "iOS", OSVersion: "27.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "user", Scope: "system", SupervisionKnown: true},
		{OS: "macOS", OSVersion: "27.0", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "user", Scope: "system", SupervisionKnown: true},
	} {
		t.Run(target.OS, func(t *testing.T) {
			var forbidden int
			for _, item := range schema.Items {
				class := declarationClass(item.Name)
				if item.Family != schema.FamilyDeclaration || item.Path != "" || class == "" {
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
				refused := support.UserEnrollmentMode == "forbidden"
				if !refused && len(support.AllowedEnrollments) > 0 {
					refused = true
					for _, enrollment := range support.AllowedEnrollments {
						if enrollment == "user" {
							refused = false
						}
					}
				}
				if !refused {
					continue
				}
				forbidden++
				row := mdmdb.GetMDMDeclarativeManifestRow{DeclarationClass: class, DeclarationType: item.Name, Identifier: "com.brewmdm.test." + class}
				capabilities := ClientCapabilities{Known: true, Readable: true, SupportedPayloads: map[string]map[string]struct{}{class: {item.Name: {}}}}
				rows, _ := EligibleManifestRows([]mdmdb.GetMDMDeclarativeManifestRow{row}, capabilities, target)
				if len(rows) != 0 {
					t.Fatalf("%s reached a User Enrollment %s manifest", item.Name, target.OS)
				}
			}
			if forbidden == 0 {
				t.Fatal("the generated tables forbid no declaration for User Enrollment")
			}
		})
	}
}
