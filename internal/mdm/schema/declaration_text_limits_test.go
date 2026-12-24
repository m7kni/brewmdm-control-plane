package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const (
	textLimitedType     = "com.apple.configuration.passcode.settings"
	textLimitedRegexKey = "CustomRegex.Regex"
	outsideDefaultType  = "com.apple.configuration.content-cache.settings"
)

// Every row names a text key of the pinned schema whose description states that
// length, so a row cannot outlive Apple's sentence.
func TestDeclarationTextLimitsQuotePinnedText(t *testing.T) {
	limits, err := loadDeclarationTextLimits()
	if err != nil {
		t.Fatal(err)
	}
	for kind, paths := range limits {
		shape, found, err := declarationShapeFor(kind)
		if err != nil || !found {
			t.Fatalf("%s: found = %v, %v", kind, found, err)
		}
		for path, limit := range paths {
			field, described := shape.fields[path]
			if !described || field.ValueType != "string" {
				t.Errorf("%s %s is not a text key", kind, path)
			}
			if sentence := fmt.Sprintf("can't exceed %d characters", limit); !strings.Contains(field.Help, sentence) {
				t.Errorf("%s %s: the pinned description does not say %q", kind, path, sentence)
			}
		}
	}
	if limits[textLimitedType][textLimitedRegexKey] == 0 {
		t.Error("the passcode expression has no row")
	}
}

func TestDeclarationTextLimitsStrictReader(t *testing.T) {
	source := declarationTextLimitsJSON
	replace := func(old, with string) []byte {
		out := bytes.Replace(source, []byte(old), []byte(with), 1)
		if bytes.Equal(out, source) {
			t.Fatalf("%s is not in the limits file", old)
		}
		return out
	}
	for name, raw := range map[string][]byte{
		"version":  replace(`"formatVersion": 1`, `"formatVersion": 2`),
		"unknown":  replace(`"characters"`, `"letters"`),
		"zero":     replace("2048", "0"),
		"negative": replace("2048", "-1"),
		"null":     replace("2048", "null"),
		"fraction": replace("2048", "2048.5"),
		"no rows":  []byte(`{"formatVersion":1,"characters":{}}`),
		"no paths": []byte(`{"formatVersion":1,"characters":{"com.example.type":{}}}`),
		"trailing": append(append([]byte{}, source...), []byte(`{}`)...),
	} {
		if _, err := parseDeclarationTextLimits(raw); !errors.Is(err, errDeclarationTextLimits) {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}

func TestValidateDeclarationPayloadBoundsTheCustomRegex(t *testing.T) {
	limits, err := loadDeclarationTextLimits()
	if err != nil {
		t.Fatal(err)
	}
	limit := limits[textLimitedType][textLimitedRegexKey]
	for _, test := range []struct {
		name, text string
		admitted   bool
	}{
		{"at the limit", strings.Repeat("a", limit), true},
		{"one character more", strings.Repeat("a", limit+1), false},
		{"characters, not bytes", strings.Repeat("é", limit), true},
		{"one more two-byte character", strings.Repeat("é", limit+1), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			payload := map[string]any{"CustomRegex": map[string]any{"Regex": test.text}}
			err := ValidateDeclarationPayload(textLimitedType, payload, payloadTarget("macOS", "system"))
			if test.admitted {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			var refused *PayloadError
			if !errors.As(err, &refused) || refused.Reason != PayloadValueRefused || refused.KeyPath != textLimitedRegexKey {
				t.Fatalf("error = %v", err)
			}
			if strings.Contains(err.Error(), test.text) {
				t.Fatal("the refusal repeats the value")
			}
		})
	}
}

// Apple documents 0 (off) as the default of a key whose range starts at 300, so
// the value an administrator would write to turn it off is legal, and no other
// value outside the range is.
func TestDeclarationDefaultOutsideItsRangeIsAdmitted(t *testing.T) {
	target := payloadTarget("macOS", "system")
	for token, admitted := range map[string]bool{
		"0": true, "0.0": true, "0e3": true, "300": true, "86400": true,
		"1": false, "299": false, "86401": false, "-1": false,
	} {
		raw := []byte(`{"DeclarativeStatusInterval":` + token + `}`)
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		if err := ValidateDeclarationPayload(outsideDefaultType, payload, target); (err == nil) != admitted {
			t.Errorf("payload %s: %v, want admitted = %v", token, err, admitted)
		}
		if err := ValidateProductivityRawNumbers(outsideDefaultType, raw); (err == nil) != admitted {
			t.Errorf("raw number %s: %v, want admitted = %v", token, err, admitted)
		}
	}
	// A token the float64 map rounds to the default is still refused.
	if err := ValidateProductivityRawNumbers(outsideDefaultType, []byte(`{"DeclarativeStatusInterval":1e-400}`)); err == nil {
		t.Error("a nonzero token was read as the default")
	}
}
