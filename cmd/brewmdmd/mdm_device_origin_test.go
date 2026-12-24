package main

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

// The ADE enrolment profile is rendered from these URLs; they follow the
// device origin when it is set and the public origin otherwise.
func TestMDMADEProfileConfigUsesDeviceOrigin(t *testing.T) {
	for name, test := range map[string]struct{ deviceOrigin, want string }{
		"absent": {"", "https://control.synthetic.invalid"},
		"set":    {"https://devices.synthetic.invalid", "https://devices.synthetic.invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			process := config.Config{PublicOrigin: "https://control.synthetic.invalid", MDM: &config.MDMConfig{DeviceOrigin: test.deviceOrigin}}
			profile, mounted, err := mdmADEProfileConfig(process)
			if err != nil || !mounted {
				t.Fatal(err)
			}
			if profile.CheckInURL.String() != test.want+"/mdm/v1/checkin" || profile.ServerURL.String() != test.want+"/mdm/v1/connect" || profile.SCEPURL.String() != test.want+"/mdm/v1/scep" {
				t.Fatalf("ADE profile URLs = %s %s %s, want origin %s", profile.CheckInURL, profile.ServerURL, profile.SCEPURL, test.want)
			}
		})
	}
}
