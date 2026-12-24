package pkgcatalogue_test

import (
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
)

// macPatcher is the patcher as a Mac lists it: macOS gives the short version in
// Version as well, so the build is never seen.
func macPatcher(short string) map[string]any {
	return map[string]any{"Identifier": aaprelease.Pinned().BundleIdentifier, "ShortVersion": short, "Version": short, "BundleSize": 1, "Installing": false}
}

func TestDefinitionRolloutRecognisesItsPatcherByShortVersion(t *testing.T) {
	t.Parallel()
	release := aaprelease.Pinned().Version
	for _, test := range []struct {
		name, steps, want string
	}{
		{"installed by this server", "send accept short", "managed"},
		{"installed by this server, window closed", "send accept close short", "managed"},
		{"another version after the installer", "send accept other", "independent"},
		{"installed by the user first", "short visit short", "independent"},
		// An earlier server read the short version as another build, gave the
		// claim up and kept what the delivery's own check had seen.
		{"claim lost to the misreading", "send accept misread visit short", "managed"},
		// Once the delivery's check has closed, nothing says the app stayed.
		{"claim lost, then the app removed and put back", "send accept misread close absent visit short", "independent"},
		{"claim lost, then another version", "send accept misread other", "independent"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			m := &claimMac{rolloutFixture: newRolloutFixture(t), preferences: true}
			m.e, m.assignment, _ = m.filesReady(t)
			for _, step := range strings.Fields(test.steps) {
				switch step {
				case "short":
					m.reports(t, macPatcher(release))
				case "other":
					m.reports(t, macPatcher("4.0.0"))
				case "misread":
					m.step(t, "150")
					m.exec(t, `UPDATE mdm_enterprise_application_deliveries SET observed_version=$2 WHERE enrolment_id=$1 AND definition_delivery_id IS NULL`, m.e, release)
				default:
					m.step(t, step)
				}
			}
			m.tick(t)
			if got := m.shown(t, m.e).ObservedInstallation; got != test.want {
				t.Fatalf("the patcher on the Mac is shown as %q, want %q", got, test.want)
			}
			if test.want != "managed" {
				return
			}
			var state string
			if err := m.h.ApplicationPool().QueryRow(m.ctx, `SELECT verification_state FROM mdm_enterprise_application_deliveries WHERE enrolment_id=$1 AND definition_delivery_id IS NULL`, m.e).Scan(&state); err != nil {
				t.Fatal(err)
			}
			if state == "acknowledged" {
				t.Errorf("the installer is still unconfirmed")
			}
			m.installs = 0
			m.poll(t)
			m.tick(t)
			if m.installs != 0 {
				t.Errorf("installers sent again = %d", m.installs)
			}
		})
	}
}
