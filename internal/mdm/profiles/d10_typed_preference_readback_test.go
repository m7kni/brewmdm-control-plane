package profiles

import (
	"testing"
	"time"
)

// A third-party preference domain keeps its date and data values through the
// strict profile validator.
func TestD10ThirdPartyTypedProfileReadback(t *testing.T) {
	validator := fixtureValidator(t)
	const domain = "com.example.typed"
	for name, value := range map[string]any{
		"date": time.Date(2030, time.January, 2, 3, 4, 5, 0, time.UTC),
		"data": []byte{0, 1, 2, 255},
	} {
		t.Run(name, func(t *testing.T) {
			profile, err := validator.Validate(thirdPartyProfile(t, domain, map[string]any{
				"Nested": []any{map[string]any{"Typed": value}, 0.0},
			}), fixtureTarget())
			if err != nil || len(profile.PayloadTypes) != 1 || profile.PayloadTypes[0] != domain {
				t.Fatalf("domain-typed profile did not survive strict readback: profile=%#v err=%v", profile, err)
			}
		})
	}
}
