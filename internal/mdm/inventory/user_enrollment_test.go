package inventory

import (
	"errors"
	"slices"
	"strings"
	"testing"

	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// The production DeviceInformation command is built from a closed candidate
// list filtered through the generated tables. For a User Enrollment target no
// query Apple forbids for User Enrollment (UDID, SerialNumber, IMEI, MEID and
// the rest) may reach the wire, on either platform.
func TestDeviceInformationQueriesNeverCarryUserEnrollmentForbiddenKeys(t *testing.T) {
	for _, target := range []mdmschema.Target{
		{OS: "iOS", OSVersion: "26.0", Platform: "ios", ModelFamily: "iPhone", Channel: "device", Enrollment: "user", Scope: "system", SupervisionKnown: true},
		{OS: "macOS", OSVersion: "26.0", Platform: "macos", ModelFamily: "Mac", Channel: "device", Enrollment: "user", Scope: "system", SupervisionKnown: true},
	} {
		t.Run(target.OS, func(t *testing.T) {
			queries, err := deviceInformationQueries(target, ^int64(0))
			if err != nil {
				t.Fatal(err)
			}
			var forbidden int
			for _, item := range mdmschema.Items {
				const prefix = "Queries.QueriesItem."
				if item.Family != mdmschema.FamilyCommand || item.Name != "DeviceInformation" || !strings.HasPrefix(item.Path, prefix) {
					continue
				}
				if !errors.Is(mdmschema.ValidateKey(mdmschema.FamilyCommand, "DeviceInformation", item.Path, target), mdmschema.ErrUserEnrollmentForbidden) {
					continue
				}
				forbidden++
				if slices.Contains(queries, strings.TrimPrefix(item.Path, prefix)) {
					t.Fatalf("query %q is forbidden for User Enrollment but was requested", strings.TrimPrefix(item.Path, prefix))
				}
			}
			if forbidden == 0 {
				t.Fatalf("generated tables list no User Enrollment forbidden DeviceInformation query for %s", target.OS)
			}
		})
	}
}
