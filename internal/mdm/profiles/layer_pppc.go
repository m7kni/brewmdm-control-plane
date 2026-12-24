package profiles

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sort"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
	"github.com/micromdm/plist"
)

// LayerPPPCProfileIdentifier is the reserved identifier of the compiled PPPC profile.
const LayerPPPCProfileIdentifier = "com.brewmdm.layer.pppc"

type LayerPPPCEntry struct {
	Key     string          `json:"key"`
	Service string          `json:"service"`
	Value   json.RawMessage `json:"value"`
}

// DecodeLayerPPPC maps a validated unsigned PPPC profile into semantic keys.
// It never treats the entire profile as an opaque unit (which would allow two
// profiles to grant the same service under unrelated identifiers).
func DecodeLayerPPPC(raw []byte) ([]LayerPPPCEntry, error) {
	validator, err := NewValidator(16 << 20)
	if err != nil {
		return nil, err
	}
	profile, err := validator.ValidateForLayer(raw)
	if err != nil {
		return nil, err
	}
	if len(profile.PayloadTypes) != 1 || profile.PayloadTypes[0] != "com.apple.TCC.configuration-profile-policy" {
		return nil, ErrInvalidProfile
	}
	var document struct {
		PayloadContent []struct {
			Services map[string][]map[string]any `plist:"Services"`
		} `plist:"PayloadContent"`
	}
	if err := plist.Unmarshal(raw, &document); err != nil || len(document.PayloadContent) != 1 {
		return nil, ErrInvalidProfile
	}
	var entries []LayerPPPCEntry
	seen := map[string]bool{}
	for service, items := range document.PayloadContent[0].Services {
		for _, item := range items {
			identifier, _ := item["Identifier"].(string)
			kind, _ := item["IdentifierType"].(string)
			code, _ := item["CodeRequirement"].(string)
			key, err := layering.CanonicalKey(layering.Setting{Kind: "pppc", Service: service, IdentifierType: kind, Identifier: identifier, CodeRequirement: code})
			if err != nil {
				return nil, err
			}
			if seen[key] {
				return nil, ErrInvalidProfile
			}
			seen[key] = true
			value, err := json.Marshal(item)
			if err != nil {
				return nil, err
			}
			entries = append(entries, LayerPPPCEntry{Key: key, Service: service, Value: value})
		}
	}
	if len(entries) == 0 {
		return nil, ErrInvalidProfile
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Key < entries[j].Key })
	return entries, nil
}

// CompilePPPC creates one per-device unit. Both the profile and payload UUID
// depend on canonical content, so a stale ProfileList cannot witness a newer
// generation's bytes under the same stable PayloadIdentifier.
func CompilePPPC(enrolment uuid.UUID, entries []LayerPPPCEntry) ([]byte, uuid.UUID, uuid.UUID, error) {
	if enrolment == uuid.Nil || len(entries) == 0 || len(entries) > 512 {
		return nil, uuid.Nil, uuid.Nil, ErrInvalidProfile
	}
	ordered := append([]LayerPPPCEntry(nil), entries...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Key < ordered[j].Key })
	services := map[string][]any{}
	for i, item := range ordered {
		if item.Service == "" || item.Key == "" || (i > 0 && ordered[i-1].Key == item.Key) || len(item.Value) == 0 {
			return nil, uuid.Nil, uuid.Nil, ErrInvalidProfile
		}
		var fields map[string]any
		if err := json.Unmarshal(item.Value, &fields); err != nil || fields == nil {
			return nil, uuid.Nil, uuid.Nil, ErrInvalidProfile
		}
		identifier, _ := fields["Identifier"].(string)
		kind, _ := fields["IdentifierType"].(string)
		code, _ := fields["CodeRequirement"].(string)
		expected, err := layering.CanonicalKey(layering.Setting{Kind: "pppc", Service: item.Service, IdentifierType: kind, Identifier: identifier, CodeRequirement: code})
		if err != nil || expected != item.Key {
			return nil, uuid.Nil, uuid.Nil, ErrInvalidProfile
		}
		services[item.Service] = append(services[item.Service], fields)
	}
	canonical, err := json.Marshal(ordered)
	if err != nil {
		return nil, uuid.Nil, uuid.Nil, err
	}
	digest := sha256.Sum256(append([]byte("brewmdm.layer-unit-content.v1\x00pppc\x00"), canonical...))
	namespace := uuid.NewSHA1(uuid.NameSpaceURL, []byte("brewmdm.layer.pppc.v1"))
	profileID := uuid.NewSHA1(namespace, append(append(append([]byte(nil), enrolment[:]...), []byte("profile")...), digest[:]...))
	payloadID := uuid.NewSHA1(namespace, append(append(append([]byte(nil), enrolment[:]...), []byte("payload")...), digest[:]...))
	raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": LayerPPPCProfileIdentifier, "PayloadUUID": profileID.String(), "PayloadDisplayName": "BrewMDM privacy settings", "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.TCC.configuration-profile-policy", "PayloadVersion": 1, "PayloadIdentifier": LayerPPPCProfileIdentifier + ".payload", "PayloadUUID": payloadID.String(), "Services": services}}})
	if err != nil {
		return nil, uuid.Nil, uuid.Nil, err
	}
	if len(raw) == 0 {
		return nil, uuid.Nil, uuid.Nil, errors.New("empty compiled PPPC unit")
	}
	return raw, profileID, payloadID, nil
}
