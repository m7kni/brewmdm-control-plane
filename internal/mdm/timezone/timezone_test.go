package timezone

import (
	"testing"

	"github.com/smallstep/pkcs7"
)

func TestForcesAutomaticReadsTheRestrictionValue(t *testing.T) {
	profile := func(payloadType, value string) []byte {
		return []byte(`<plist version="1.0"><dict><key>PayloadType</key><string>Configuration</string><key>PayloadContent</key><array><dict><key>PayloadType</key><string>` +
			payloadType + `</string><key>forceAutomaticDateAndTime</key>` + value + `</dict></array></dict></plist>`)
	}
	signed, err := pkcs7.DegenerateCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := pkcs7.NewSignedData(profile("com.apple.applicationaccess", "<true/>"))
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := data.Finish()
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		raw  []byte
		want bool
	}{
		"on":                   {profile("com.apple.applicationaccess", "<true/>"), true},
		"on in a signed one":   {wrapped, true},
		"off":                  {profile("com.apple.applicationaccess", "<false/>"), false},
		"another payload type": {profile("com.example.other", "<true/>"), false},
		"signed with nothing":  {signed, false},
		"unreadable":           {[]byte("not a profile"), false},
	} {
		if got := forcesAutomatic(test.raw); got != test.want {
			t.Errorf("%s: forces = %v, want %v", name, got, test.want)
		}
	}
}

func TestValidAdmitsKnownZonesOnly(t *testing.T) {
	for name, want := range map[string]bool{"Europe/London": true, "UTC": true, "": false, "Local": false, "Europe/Atlantis": false, "../etc/passwd": false, "Europe/London ": false} {
		if got := Valid(name); got != want {
			t.Errorf("Valid(%q) = %v, want %v", name, got, want)
		}
	}
}
