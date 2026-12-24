package declarative

import "encoding/json"

type ClientCapabilities struct {
	Known                bool
	Readable             bool
	SupportedPayloads    map[string]map[string]struct{}
	StatusItemsKnown     bool
	SupportedStatusItems map[string]struct{}
	// SupportedVersions and SupportedFeatures are the protocol versions and
	// optional protocol features the client advertises. Either is empty when the
	// client reports none or reports a value Apple's schema does not describe.
	SupportedVersions map[string]struct{}
	SupportedFeatures map[string]struct{}
}

func ParseClientCapabilities(raw []byte) ClientCapabilities {
	if string(raw) == "{}" {
		return ClientCapabilities{}
	}
	var wire struct {
		SupportedVersions json.RawMessage `json:"supported-versions"`
		SupportedFeatures json.RawMessage `json:"supported-features"`
		SupportedPayloads struct {
			Declarations map[string][]string `json:"declarations"`
			StatusItems  json.RawMessage     `json:"status-items"`
		} `json:"supported-payloads"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return ClientCapabilities{}
	}
	if wire.SupportedPayloads.Declarations == nil {
		return ClientCapabilities{}
	}
	result := ClientCapabilities{Known: true, Readable: true, SupportedPayloads: map[string]map[string]struct{}{}}
	for class, key := range map[string]string{"activation": "activations", "configuration": "configurations", "asset": "assets", "management": "management"} {
		values, ok := wire.SupportedPayloads.Declarations[key]
		if !ok {
			continue
		}
		result.SupportedPayloads[class] = map[string]struct{}{}
		for _, value := range values {
			result.SupportedPayloads[class][value] = struct{}{}
		}
	}
	result.SupportedVersions, _ = capabilityNames(wire.SupportedVersions)
	result.SupportedFeatures = map[string]struct{}{}
	var features map[string]json.RawMessage
	if err := json.Unmarshal(wire.SupportedFeatures, &features); err == nil {
		for feature := range features {
			result.SupportedFeatures[feature] = struct{}{}
		}
	}
	result.SupportedStatusItems, result.StatusItemsKnown = capabilityNames(wire.SupportedPayloads.StatusItems)
	return result
}

// capabilityNames accepts Apple's array of strings as a whole. A malformed
// member cannot establish support, even when other members name known values.
func capabilityNames(raw json.RawMessage) (map[string]struct{}, bool) {
	var names []string
	if err := json.Unmarshal(raw, &names); err != nil || names == nil {
		return nil, false
	}
	items := make(map[string]struct{}, len(names))
	for _, name := range names {
		if name == "" { // JSON null also decodes to an empty string in a new slice.
			return nil, false
		}
		items[name] = struct{}{}
	}
	return items, true
}

func (c ClientCapabilities) PermitsStatusItem(name string) bool {
	if !c.StatusItemsKnown {
		return false
	}
	_, ok := c.SupportedStatusItems[name]
	return ok
}

// SupportsVersion reports whether the client advertises a protocol version.
func (c ClientCapabilities) SupportsVersion(version string) bool {
	_, ok := c.SupportedVersions[version]
	return ok
}

// SupportsFeature reports whether the client advertises an optional protocol feature.
func (c ClientCapabilities) SupportsFeature(feature string) bool {
	_, ok := c.SupportedFeatures[feature]
	return ok
}

func (c ClientCapabilities) Permits(class, declarationType string) bool {
	if !c.Known {
		return false
	}
	_, ok := c.SupportedPayloads[class][declarationType]
	return ok
}
