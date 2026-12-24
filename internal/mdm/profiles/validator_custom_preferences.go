package profiles

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/custompref"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// customPreferenceValidator is built once from the embedded limits. A failure
// to load them leaves it nil and every third-party payload is refused.
var customPreferenceValidator = sync.OnceValues(custompref.New)

// validateThirdPartyPayload checks a payload whose type Apple's schema does not
// define. Apple's own namespace is never admitted here, so an unknown com.apple
// type or key keeps the generated-schema refusal. The payload must target
// macOS: other platforms ignore unknown payload types, which would report a
// delivery that had no effect.
func validateThirdPartyPayload(payload profilePayload, target schema.Target) error {
	if target.OS != "macOS" {
		return ErrInvalidProfile
	}
	// A third-party payload is applied through managed preferences, so it takes
	// the generated User Enrollment verdict of that row (no keys are matched:
	// the domain's own keys are not in Apple's schema).
	if err := schema.UserEnrollmentRefusal(schema.FamilyProfile, "com.apple.ManagedClient.preferences", nil, target); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidProfile, err)
	}
	validator, err := customPreferenceValidator()
	if err != nil {
		return ErrInvalidProfile
	}
	dict, ok := customPreferenceDictionary(payload.value)
	if !ok {
		return ErrInvalidProfile
	}
	if err := validator.ValidatePayload(payload.payloadType, dict); err != nil {
		return ErrInvalidProfile
	}
	return nil
}

func customPreferenceDictionary(value plistValue) (map[string]custompref.Value, bool) {
	result := make(map[string]custompref.Value, len(value.dict))
	for key, child := range value.dict {
		converted, ok := customPreferenceValue(child)
		if !ok {
			return nil, false
		}
		result[key] = converted
	}
	return result, true
}

func customPreferenceValue(value plistValue) (custompref.Value, bool) {
	switch value.kind {
	case "string":
		return custompref.Value{Kind: custompref.KindString, Str: value.text}, true
	case "integer":
		parsed, err := strconv.ParseInt(strings.TrimSpace(value.text), 10, 64)
		return custompref.Value{Kind: custompref.KindInteger, Int: parsed}, err == nil
	case "real":
		parsed, err := strconv.ParseFloat(strings.TrimSpace(value.text), 64)
		return custompref.Value{Kind: custompref.KindReal, Real: parsed}, err == nil
	case "true", "false":
		return custompref.Value{Kind: custompref.KindBool, Bool: value.kind == "true"}, true
	case "date":
		parsed, err := time.Parse(time.RFC3339Nano, value.text)
		return custompref.Value{Kind: custompref.KindDate, Date: parsed}, err == nil
	case "data":
		// The strict plist reader allows whitespace in data. Retain that
		// syntax but reject nonzero pad bits in this newly admitted branch.
		compact := strings.Map(func(r rune) rune {
			if unicode.IsSpace(r) {
				return -1
			}
			return r
		}, value.text)
		parsed, err := base64.StdEncoding.Strict().DecodeString(compact)
		return custompref.Value{Kind: custompref.KindData, Data: parsed}, err == nil
	case "array":
		items := make([]custompref.Value, 0, len(value.array))
		for _, child := range value.array {
			converted, ok := customPreferenceValue(child)
			if !ok {
				return custompref.Value{}, false
			}
			items = append(items, converted)
		}
		return custompref.Value{Kind: custompref.KindArray, Array: items}, true
	case "dict":
		dict, ok := customPreferenceDictionary(value)
		return custompref.Value{Kind: custompref.KindDict, Dict: dict}, ok
	default:
		return custompref.Value{}, false
	}
}
