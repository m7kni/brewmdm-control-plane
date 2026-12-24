package builderread

import (
	"encoding/json"
	"sort"
	"strings"
	"sync"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// ActivationConfigurations returns the identifiers an activation payload lists
// in StandardConfigurations, de-duplicated and sorted. A missing or malformed
// list yields none; the save route, not this read, decides validity.
func ActivationConfigurations(payload []byte) []string {
	var value struct {
		StandardConfigurations []any `json:"StandardConfigurations"`
	}
	if json.Unmarshal(payload, &value) != nil {
		return []string{}
	}
	seen := map[string]struct{}{}
	for _, item := range value.StandardConfigurations {
		if identifier, ok := item.(string); ok && identifier != "" {
			seen[identifier] = struct{}{}
		}
	}
	return sortedKeys(seen)
}

// assetReferenceKeys is derived from the generated builder catalogue, never a
// hand-written list: for each declaration payload type, the wire keys whose
// string value names an asset declaration, and the wire keys of arrays whose
// string elements do (Apple's *AssetReference / *AssetReferences fields).
type assetReferenceKeys struct {
	scalar map[string]struct{}
	array  map[string]struct{}
}

var loadAssetReferenceKeys = sync.OnceValues(func() (map[string]assetReferenceKeys, error) {
	catalogue, err := schema.LoadBuilderCatalogue()
	if err != nil {
		return nil, err
	}
	result := map[string]assetReferenceKeys{}
	for _, summary := range catalogue.Types {
		if summary.Family != schema.BuilderFamilyDeclaration {
			continue
		}
		descriptor, found, err := schema.LookupBuilderDescriptor(summary.Family, summary.Schema)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		byPath := map[string]schema.BuilderField{}
		for _, field := range descriptor.Type.Fields {
			byPath[field.Path] = field
		}
		keys := assetReferenceKeys{scalar: map[string]struct{}{}, array: map[string]struct{}{}}
		for _, field := range descriptor.Type.Fields {
			if field.ValueType != "string" || !strings.Contains(field.WireKey, "AssetReference") {
				continue
			}
			if field.ArrayItem {
				if cut := strings.LastIndex(field.Path, "."); cut > 0 {
					if parent, ok := byPath[field.Path[:cut]]; ok && parent.ValueType == "array" {
						keys.array[parent.WireKey] = struct{}{}
					}
				}
				continue
			}
			keys.scalar[field.WireKey] = struct{}{}
		}
		if len(keys.scalar) > 0 || len(keys.array) > 0 {
			result[descriptor.Type.PayloadType] = keys
		}
	}
	return result, nil
})

// AssetReferences returns the asset declaration identifiers a configuration
// payload of declarationType references, de-duplicated and sorted. Keys come
// from the generated catalogue for that type; any depth is searched, because
// Apple nests references in dictionaries and array elements.
func AssetReferences(declarationType string, payload []byte) ([]string, error) {
	all, err := loadAssetReferenceKeys()
	if err != nil {
		return nil, err
	}
	keys, ok := all[declarationType]
	if !ok {
		return []string{}, nil
	}
	var value any
	if json.Unmarshal(payload, &value) != nil {
		return []string{}, nil
	}
	seen := map[string]struct{}{}
	var walk func(any)
	walk = func(node any) {
		switch typed := node.(type) {
		case map[string]any:
			for key, child := range typed {
				if _, scalar := keys.scalar[key]; scalar {
					if identifier, ok := child.(string); ok && identifier != "" {
						seen[identifier] = struct{}{}
					}
				}
				if _, array := keys.array[key]; array {
					if items, ok := child.([]any); ok {
						for _, item := range items {
							if identifier, ok := item.(string); ok && identifier != "" {
								seen[identifier] = struct{}{}
							}
						}
					}
				}
				walk(child)
			}
		case []any:
			for _, child := range typed {
				walk(child)
			}
		}
	}
	walk(value)
	return sortedKeys(seen), nil
}

func sortedKeys(set map[string]struct{}) []string {
	result := make([]string, 0, len(set))
	for key := range set {
		result = append(result, key)
	}
	sort.Strings(result)
	return result
}
