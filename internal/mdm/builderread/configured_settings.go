package builderread

import (
	"encoding/json"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settingoverlap"
)

// ConfiguredSetting is an Apple-defined key with its safely displayable
// content. Neither binary files nor arbitrary administrator keys are named.
type ConfiguredSetting struct {
	Key, Canonical string
	Value          json.RawMessage
	Masked         bool
}

func ConfiguredSettings(profile bool, kind string, raw []byte) ([]ConfiguredSetting, bool) {
	result := []ConfiguredSetting{}
	if profile {
		partial := false
		values, err := profileSettings(raw)
		if err != nil {
			return nil, true
		}
		for _, value := range values {
			if value.canonical == "" {
				partial = true
				continue
			}
			_, key, _ := strings.Cut(value.canonical, "/")
			item := ConfiguredSetting{Key: key, Canonical: value.canonical, Masked: value.masked}
			if !item.Masked {
				item.Value = value.value
				// These profile keys express the opposite of the declaration
				// requirement. Keep the original values in revision history.
				switch item.Canonical {
				case "com.apple.configuration.passcode.settings/RequireComplexPasscode",
					"com.apple.configuration.safari.settings/AllowDisablingFraudWarning":
					switch string(value.value) {
					case "true":
						item.Value = json.RawMessage("false")
					case "false":
						item.Value = json.RawMessage("true")
					default:
						item.Value, item.Masked, partial = nil, true, true
					}
				}
			}
			result = append(result, item)
		}
		return result, partial
	}
	read := settingoverlap.ReadDeclaration("configuration", kind, raw)
	root, ok := decodeObject(raw)
	if !ok {
		return nil, true
	}
	for _, setting := range read.Settings {
		path := []string{setting.Key}
		if _, literal := root[setting.Key]; !literal {
			path = strings.Split(setting.Key, ".")
		}
		item := ConfiguredSetting{Key: setting.Key, Canonical: setting.Canonical}
		item.Masked = pathCrosses(root, path, kind, ownerMasking)
		if !item.Masked {
			item.Value, item.Masked = valueAt(root, path, ownerMasking, inlineMemberAt(root, path, kind, ownerMasking))
			if item.Masked {
				item.Value = nil
			}
		}
		result = append(result, item)
	}
	return result, read.Opaque || read.Skipped || len(read.Settings) == 0
}
