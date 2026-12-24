package statusfacts

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

const FirewallInventoryPath = "SecurityInfo/SecurityInfo/FirewallSettings"
const MaxFirewallApplications = 256
const MaxFirewallBytes = 128 << 10

// FirewallFact is a closed inventory format, separate from the DDM registry.
// Missing settings remain unknown; present false is an observation.
type FirewallFact struct {
	SchemaVersion int               `json:"schemaVersion"`
	State         string            `json:"state"`
	Settings      *FirewallSettings `json:"settings"`
}
type FirewallSettings struct {
	FirewallEnabled  *bool                  `json:"FirewallEnabled,omitempty"`
	BlockAllIncoming *bool                  `json:"BlockAllIncoming,omitempty"`
	StealthMode      *bool                  `json:"StealthMode,omitempty"`
	Applications     *[]FirewallApplication `json:"Applications,omitempty"`
	LoggingEnabled   *bool                  `json:"LoggingEnabled,omitempty"`
	LoggingOption    *string                `json:"LoggingOption,omitempty"`
}
type FirewallApplication struct {
	Allowed  *bool   `json:"Allowed,omitempty"`
	BundleID *string `json:"BundleID,omitempty"`
	Name     *string `json:"Name,omitempty"`
}

func DecodeFirewall(raw []byte) (FirewallFact, error) {
	var fact FirewallFact
	if len(raw) > MaxFirewallBytes {
		return fact, errors.New("firewall fact exceeds byte budget")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&fact) != nil || decoder.Decode(new(any)) != io.EOF || fact.SchemaVersion != 1 || (fact.State != "reported" && fact.State != "invalid") || (fact.State == "reported") != (fact.Settings != nil) {
		return fact, errors.New("invalid firewall fact")
	}
	// Check the original keys for explicitly-null optional fields, which
	// would otherwise erase the distinction between omitted and malformed values.
	var original map[string]json.RawMessage
	if json.Unmarshal(raw, &original) != nil || len(original) != 3 {
		return fact, errors.New("invalid firewall envelope")
	}
	if fact.Settings != nil {
		var settings map[string]json.RawMessage
		if json.Unmarshal(original["settings"], &settings) != nil || settings == nil {
			return fact, errors.New("invalid firewall settings")
		}
		for _, value := range settings {
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return fact, errors.New("null firewall setting")
			}
		}
		if fact.Settings.LoggingOption != nil && !contains([]string{"throttled", "brief", "detail"}, *fact.Settings.LoggingOption) {
			return fact, errors.New("invalid firewall logging option")
		}
		if fact.Settings.Applications != nil {
			if len(*fact.Settings.Applications) > MaxFirewallApplications {
				return fact, errors.New("firewall applications exceed budget")
			}
			var apps []map[string]json.RawMessage
			if json.Unmarshal(settings["Applications"], &apps) != nil || apps == nil {
				return fact, errors.New("invalid firewall applications")
			}
			for _, app := range apps {
				if app == nil {
					return fact, errors.New("null firewall application")
				}
				for _, v := range app {
					if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
						return fact, errors.New("null firewall application field")
					}
				}
			}
			for _, app := range *fact.Settings.Applications {
				if app.BundleID != nil && len(*app.BundleID) > 4096 || app.Name != nil && len(*app.Name) > 4096 {
					return fact, errors.New("firewall application string exceeds budget")
				}
			}
		}
	}
	if !firewallFitsJSONBBudget(fact) {
		return fact, errors.New("firewall fact exceeds PostgreSQL JSONB byte budget")
	}
	return fact, nil
}

// PostgreSQL jsonb::text adds a space after every object colon and separator.
// Measure that overhead over the closed typed shape before persistence. Go's
// string escaping is at least as large as JSONB's, so this is conservative; a
// near-limit response becomes invalid inventory instead of rolling back its
// acknowledgement and keeping an older good-looking observation usable.
func firewallFitsJSONBBudget(fact FirewallFact) bool {
	canonical, err := json.Marshal(fact)
	if err != nil {
		return false
	}
	spacing := 5 // three required envelope keys: three colons and two commas
	if settings := fact.Settings; settings != nil {
		fields := 0
		for _, present := range []bool{settings.FirewallEnabled != nil, settings.BlockAllIncoming != nil, settings.StealthMode != nil, settings.Applications != nil, settings.LoggingEnabled != nil, settings.LoggingOption != nil} {
			if present {
				fields++
			}
		}
		if fields > 0 {
			spacing += 2*fields - 1
		}
		if settings.Applications != nil {
			apps := *settings.Applications
			if len(apps) > 0 {
				spacing += len(apps) - 1
			}
			for _, app := range apps {
				fields := 0
				for _, present := range []bool{app.Allowed != nil, app.BundleID != nil, app.Name != nil} {
					if present {
						fields++
					}
				}
				if fields > 0 {
					spacing += 2*fields - 1
				}
			}
		}
	}
	return len(canonical)+spacing <= MaxFirewallBytes
}
