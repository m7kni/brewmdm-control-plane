package profiles

import (
	"encoding/json"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// validateSystemExtensionsPayload is the dedicated server-editor authority;
// legacy raw-upload value validation is deliberately unchanged.
func validateSystemExtensionsPayload(raw json.RawMessage) (map[string]any, error) {
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil || payload == nil {
		return nil, ErrInvalidProfile
	}
	fields := schema.GeneratedSystemExtensionsEditorDescriptor.Fields
	var validate func(schema.SystemExtensionsEditorDescriptorField, any) bool
	children := func(path string) []schema.SystemExtensionsEditorDescriptorField {
		var result []schema.SystemExtensionsEditorDescriptorField
		for _, field := range fields {
			var parent string
			if !strings.Contains(field.Path, ".") {
				parent = ""
			} else {
				parent = field.Path[:strings.LastIndex(field.Path, ".")]
			}
			if parent == path {
				result = append(result, field)
			}
		}
		return result
	}
	validate = func(field schema.SystemExtensionsEditorDescriptorField, value any) bool {
		switch field.ValueType {
		case "boolean":
			_, ok := value.(bool)
			return ok
		case "string":
			text, ok := value.(string)
			if !ok || strings.TrimSpace(text) == "" {
				return false
			}
			if len(field.Range) > 0 {
				for _, allowed := range field.Range {
					if text == allowed {
						return true
					}
				}
				return false
			}
			return true
		case "array":
			entries, ok := value.([]any)
			nested := children(field.Path)
			if !ok || len(nested) != 1 {
				return false
			}
			for _, entry := range entries {
				if !validate(nested[0], entry) {
					return false
				}
			}
			return true
		case "dictionary":
			entries, ok := value.(map[string]any)
			nested := children(field.Path)
			if !ok || len(nested) != 1 || nested[0].WireKey != "ANY" {
				return false
			}
			for key, entry := range entries {
				if strings.TrimSpace(key) == "" || !validate(nested[0], entry) {
					return false
				}
			}
			return true
		default:
			return false
		}
	}
	for key, value := range payload {
		found := false
		for _, field := range children("") {
			if key == field.WireKey {
				found = true
				if !validate(field, value) {
					return nil, ErrInvalidProfile
				}
				break
			}
		}
		if !found {
			return nil, ErrInvalidProfile
		}
	}
	// Apple's pinned AllowedTeamIdentifiers/AllowedSystemExtensions prose
	// forbids approving the same team through both forms.
	if teams, ok := payload["AllowedTeamIdentifiers"].([]any); ok {
		allowed, _ := payload["AllowedSystemExtensions"].(map[string]any)
		for _, team := range teams {
			if _, exists := allowed[team.(string)]; exists {
				return nil, ErrInvalidProfile
			}
		}
	}
	// The pinned non-removable fields each forbid overlap with the removable
	// set. Compare team+bundle pairs, not unrelated teams' bundle names.
	removable, _ := payload["RemovableSystemExtensions"].(map[string]any)
	for _, key := range []string{"NonRemovableSystemExtensions", "NonRemovableFromUISystemExtensions"} {
		fixed, _ := payload[key].(map[string]any)
		for team, entries := range removable {
			other, _ := fixed[team].([]any)
			for _, bundle := range entries.([]any) {
				for _, blocked := range other {
					if bundle == blocked {
						return nil, ErrInvalidProfile
					}
				}
			}
		}
	}
	return payload, nil
}
