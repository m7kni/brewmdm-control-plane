package custompref

import (
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
)

// Validator holds the decoded limits. It has no storage dependency.
type Validator struct {
	limits Limits
}

// New builds a Validator from the embedded limits, failing closed when they
// cannot be decoded.
func New() (*Validator, error) {
	limits, err := LoadLimits()
	if err != nil {
		return nil, err
	}
	return &Validator{limits: limits}, nil
}

// Limits returns the budgets in force.
func (v *Validator) Limits() Limits { return v.limits }

// ValidatePayload checks one third-party payload as carried inside a profile:
// its PayloadType is the domain and its remaining keys, after the profile
// envelope keys, are the typed preference dictionary. This also validates
// stored profiles during withdrawal, so it does not apply authoring policy.
func (v *Validator) ValidatePayload(payloadType string, dict map[string]Value) error {
	if err := v.validatePayloadDomain(payloadType); err != nil {
		return err
	}
	values := make(map[string]Value, len(dict))
	for key, value := range dict {
		if envelopeKey(key) {
			if err := v.validateEnvelopeValue(key, value); err != nil {
				return err
			}
			continue
		}
		values[key] = value
	}
	return v.ValidateValues(values)
}

// validateEnvelopeValue types the profile envelope keys that may sit in a
// payload. PayloadType, PayloadVersion, PayloadIdentifier and PayloadUUID are
// checked by the profile container parser; the rest are strings except the
// removal flag, which is a boolean. PayloadEnabled keeps any type here, because
// the upload rule refuses a value that is not true and stored profiles must
// still validate.
func (v *Validator) validateEnvelopeValue(key string, value Value) error {
	want := KindString
	switch key {
	case "PayloadType", "PayloadVersion", "PayloadIdentifier", "PayloadUUID":
		return nil
	case "PayloadRemovalDisallowed":
		want = KindBool
	case "PayloadEnabled":
		want = value.Kind
	}
	if value.Kind != want {
		return fmt.Errorf("%w: envelope key has the wrong type", ErrValueType)
	}
	return v.validateValue(value, 1, &valueBudget{})
}

// Request is one custom preference-domain profile to build. The caller owns
// the identifiers: they are inputs, so equal requests give equal bytes.
type Request struct {
	ProfileIdentifier string
	DisplayName       string
	Domain            string
	Values            map[string]Value
}

// Build validates the request and serialises it as an unsigned configuration
// profile with one payload whose PayloadType is the domain. The bytes are
// deterministic: dictionary keys are sorted by the serialiser and both UUIDs
// derive from the profile identifier alone, so a revision of the same
// identifier keeps its UUIDs and an identical request is byte-identical.
func (v *Validator) Build(request Request) ([]byte, error) {
	if request.ProfileIdentifier == "" || len(request.ProfileIdentifier) > v.limits.ProfileIdentifierBytes || !xmlText(request.ProfileIdentifier) ||
		strings.ContainsAny(request.ProfileIdentifier, "\t\n") ||
		request.DisplayName == "" || len(request.DisplayName) > v.limits.DisplayNameBytes || !xmlText(request.DisplayName) {
		return nil, fmt.Errorf("%w: profile identity", ErrInvalid)
	}
	if strings.HasPrefix(strings.ToLower(request.ProfileIdentifier), "app.brewmdm.") || strings.HasPrefix(request.ProfileIdentifier, "com.brewmdm.layer.") || strings.HasPrefix(request.ProfileIdentifier, "com.brewmdm.profile.") {
		return nil, fmt.Errorf("%w: profile identifier is reserved", ErrInvalid)
	}
	if err := v.ValidateDomain(request.Domain); err != nil {
		return nil, err
	}
	if err := v.validateValues(request.Values, true); err != nil {
		return nil, err
	}
	profileUUID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("brewmdm.custompref.profile.v1\x00"+request.ProfileIdentifier))
	payloadUUID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("brewmdm.custompref.payload.v1\x00"+request.ProfileIdentifier))
	payload := encodeDict(request.Values)
	payload["PayloadType"] = request.Domain
	payload["PayloadVersion"] = 1
	payload["PayloadIdentifier"] = request.ProfileIdentifier + ".preferences"
	payload["PayloadUUID"] = payloadUUID.String()
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1,
		"PayloadIdentifier": request.ProfileIdentifier, "PayloadUUID": profileUUID.String(),
		"PayloadDisplayName": request.DisplayName, "PayloadContent": []any{payload},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: serialisation", ErrInvalid)
	}
	if len(raw) > v.limits.PayloadBytes {
		return nil, fmt.Errorf("%w: serialised profile size", ErrLimit)
	}
	return raw, nil
}

func encodeDict(dict map[string]Value) map[string]any {
	result := make(map[string]any, len(dict)+4)
	for key, value := range dict {
		result[key] = encodeValue(value)
	}
	return result
}

func encodeValue(value Value) any {
	switch value.Kind {
	case KindString:
		return value.Str
	case KindInteger:
		return value.Int
	case KindReal:
		return value.Real
	case KindBool:
		return value.Bool
	case KindDate:
		return value.Date
	case KindData:
		return value.Data
	case KindArray:
		items := make([]any, 0, len(value.Array))
		for _, item := range value.Array {
			items = append(items, encodeValue(item))
		}
		return items
	default:
		return encodeDict(value.Dict)
	}
}
