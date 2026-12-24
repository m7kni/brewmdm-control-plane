package profiles

import (
	"encoding/json"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// validateManagedLoginContainers retains the raw structure needed to elide
// canonical array-item markers safely. Key paths alone cannot distinguish an
// array of dictionaries from a dictionary or nested arrays. This is deliberately
// limited to managed-login container positions, not required or scalar fields.
func validateManagedLoginContainers(payload profilePayload) error {
	if payload.payloadType != schema.GeneratedManagedLoginItemsEditorPayloadType {
		return nil
	}
	var descriptor struct {
		PayloadType string `json:"payloadType"`
		Fields      []struct {
			Path      string `json:"path"`
			WireKey   string `json:"wireKey"`
			ValueType string `json:"valueType"`
		} `json:"fields"`
	}
	if err := json.Unmarshal(schema.GeneratedManagedLoginItemsEditorDescriptor, &descriptor); err != nil || descriptor.PayloadType != payload.payloadType {
		return ErrInvalidProfile
	}
	for itemPath, structural := range schema.GeneratedManagedLoginItemsEditorArrayItemPaths {
		if !structural {
			continue
		}
		// The pinned managed-login descriptor has a root array with dictionary
		// items. Refuse an unsupported metadata shape rather than guessing a
		// wire path or extending this into a generic structural validator.
		parentPath, _, found := strings.Cut(itemPath, ".")
		if !found || strings.Count(itemPath, ".") != 1 {
			return ErrInvalidProfile
		}
		wireKey, parentType, itemType := "", "", ""
		for _, field := range descriptor.Fields {
			if field.Path == parentPath {
				wireKey, parentType = field.WireKey, field.ValueType
			}
			if field.Path == itemPath {
				itemType = field.ValueType
			}
		}
		if wireKey == "" || parentType != "array" || itemType != "dictionary" {
			return ErrInvalidProfile
		}
		container, present := payload.value.dict[wireKey]
		if !present {
			continue // Preserve the existing absence/required-field contract.
		}
		if container.kind != "array" {
			return ErrInvalidProfile
		}
		for _, item := range container.array {
			if item.kind != "dict" {
				return ErrInvalidProfile
			}
		}
	}
	return nil
}
