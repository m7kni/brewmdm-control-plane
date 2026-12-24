package profiles

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/custompref"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func TestD11RawTypedPreferencePreservesXML(t *testing.T) {
	const domain = "com.example.typed"
	raw := thirdPartyProfile(t, domain, map[string]any{
		"Date": time.Date(2030, time.January, 2, 3, 4, 5, 0, time.UTC),
		"Data": []byte{0, 1, 2, 255},
	})
	raw = bytes.Replace(raw, []byte("2030-01-02T03:04:05Z"), []byte("2030-01-02T03:04:05.125+01:00"), 1)
	raw = bytes.Replace(raw, []byte("AAEC/w=="), []byte("AAEC\n/w=="), 1)
	if !bytes.Contains(raw, []byte(".125+01:00")) || !bytes.Contains(raw, []byte("AAEC\n/w==")) {
		t.Fatal("fixture must include an offset, fractional seconds and base64 whitespace")
	}
	profile, err := fixtureValidator(t).Validate(raw, fixtureTarget())
	if err != nil || !bytes.Equal(profile.Raw, raw) || len(profile.PayloadTypes) != 1 || profile.PayloadTypes[0] != domain {
		t.Fatalf("raw profile changed or was refused: %v", err)
	}
}

func TestD11RawTypedPreferenceRefusals(t *testing.T) {
	const domain = "com.example.typed"
	raw := thirdPartyProfile(t, domain, map[string]any{"Nested": map[string]any{"Blob": []byte{'x'}}})
	for name, replacement := range map[string]string{
		"bad base64":          "<data>***</data>",
		"nonzero pad bits":    "<data>eB==</data>",
		"bad date":            "<date>2030-02-31T03:04:05Z</date>",
		"nested markup":       "<date><string>2030-01-02T03:04:05Z</string></date>",
		"unknown kind":        "<uid>1</uid>",
		"duplicate typed key": "<data>eA==</data><key>Blob</key><data>eA==</data>",
		"invalid UTF-8":       "<data>\xff</data>",
	} {
		t.Run(name, func(t *testing.T) {
			mutated := bytes.Replace(raw, []byte("<data>eA==</data>"), []byte(replacement), 1)
			if bytes.Equal(raw, mutated) {
				t.Fatal("fixture mutation did not apply")
			}
			if _, err := fixtureValidator(t).Validate(mutated, fixtureTarget()); !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("malformed typed value admitted: %v", err)
			}
		})
	}

	limits, err := custompref.LoadLimits()
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, limits.PayloadBytes/2+1)
	over := thirdPartyProfile(t, domain, map[string]any{"Nested": []any{chunk, chunk}})
	// Admit the outer XML size so the third-party payload's own data budget
	// must refuse the two individually bounded leaves.
	validator, err := NewValidator(len(over))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validator.Validate(over, fixtureTarget()); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("combined decoded data over limit admitted: %v", err)
	}

	user := fixtureTarget()
	user.Enrollment = "user"
	if _, err := fixtureValidator(t).Validate(raw, user); !errors.Is(err, schema.ErrUserEnrollmentForbidden) {
		t.Fatalf("typed payload did not retain Apple's User Enrollment refusal: %v", err)
	}
	ios := schema.Target{OS: "iOS", OSVersion: "18.0", Channel: "device", Enrollment: "device", Scope: "system", Platform: "ios", ModelFamily: "iPhone"}
	if _, err := fixtureValidator(t).Validate(raw, ios); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("typed payload admitted on iOS: %v", err)
	}

	apple := bytes.ReplaceAll(raw, []byte(domain), []byte("com.apple.notAGeneratedType"))
	if _, err := fixtureValidator(t).Validate(apple, fixtureTarget()); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("unrecognised Apple domain admitted: %v", err)
	}
}
