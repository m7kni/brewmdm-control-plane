package schema_test

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// This compares Apple support metadata only. The revision selects a test
// fixture, not a contract for a device. No profile payloads are involved.
func TestPinnedExtensibleSSOSharedIPadSupport(t *testing.T) {
	const (
		current  = "4247d8083a5d86f9e10df303ba5f60d7e5f48f3c"
		release  = "9e7fdbe23990b2551c4b29b39bc8b0de956805eb"
		seed2    = "df578fcd31a25b1a301599e30ef1e126a8f04448"
		standard = "com.apple.extensiblesso"
		kerberos = "com.apple.extensiblesso(kerberos)"
	)
	type sourceKey struct{ revision, variant string }
	type channels struct{ device, user bool }
	// Transcribed from apple/device-management at the listed revisions:
	// mdm/profiles/<variant>.yaml, payload.supportedOS.iOS.sharedipad.
	fixtures := map[sourceKey]channels{
		{current, standard}: {device: true, user: true},
		{current, kerberos}: {device: true, user: true},
		{release, standard}: {device: false, user: true},
		{release, kerberos}: {device: false, user: true},
		{seed2, standard}:   {device: true, user: true},
		{seed2, kerberos}:   {device: true, user: true},
	}

	const deviceRefusal = "com.apple.extensiblesso is unavailable on the Shared iPad device channel"
	for _, revision := range []struct {
		label, pin, wantDeviceRefusal string
	}{
		{"27.2-release", release, deviceRefusal},
		{"27.3-seed-2", seed2, ""},
		{"27.3-release", current, ""},
	} {
		for _, variant := range []string{standard, kerberos} {
			t.Run(revision.label+"/"+variant, func(t *testing.T) {
				row, ok := fixtures[sourceKey{revision.pin, variant}]
				if !ok {
					t.Fatalf("missing Shared iPad support fixture for %s at %s", variant, revision.pin)
				}
				support := []schema.BuilderSupport{{
					OS: "iOS", Introduced: "13.0", SharedIPadMode: "allowed",
					SharedIPadDeviceChannel: &row.device, SharedIPadUserChannel: &row.user,
				}}
				for _, channel := range []struct{ name, scope, wantRefusal string }{
					{"device", "system", revision.wantDeviceRefusal},
					{"user", "user", ""},
				} {
					t.Run(channel.name, func(t *testing.T) {
						// Keep the OS version fixed across the source revisions.
						target := schema.Target{
							OS: "iOS", OSVersion: "27.3", Platform: "ios", ModelFamily: "iPad",
							Channel: channel.name, Scope: channel.scope, Enrollment: "supervised",
							SupervisionKnown: true, Supervised: true, ADE: true, SharedIPad: true,
						}
						assertRefusal := func(source string, err error) {
							t.Helper()
							got := ""
							if err != nil {
								got = err.Error()
							}
							if got != channel.wantRefusal {
								t.Errorf("%s: refusal = %q; want %q", source, got, channel.wantRefusal)
							}
						}
						assertRefusal("pinned support fixture", schema.ValidateSupport(standard, support, target))
						if revision.pin == release {
							target.OSVersion = "27.2"
						}
						if revision.pin == release || revision.pin == current {
							assertRefusal("generated release root", schema.ValidateKey(schema.FamilyProfile, standard, "", target, variant))
						}
					})
				}
			})
		}
	}
}
