package statusfacts

import (
	"encoding/json"
	"time"
)

// BackgroundTask is registration evidence, never execution or policy enforcement.
// Source: Apple device-management Release-v27.0 services.background-task.
type BackgroundTask struct {
	Identifier    string             `json:"identifier"`
	UID           int64              `json:"uid"`
	Path          string             `json:"path"`
	State         string             `json:"state"`
	Type          string             `json:"type"`
	CodeSignature *string            `json:"code-signature,omitempty"`
	Launchd       *BackgroundLaunchd `json:"launchd,omitempty"`
	ObservedAt    time.Time          `json:"observedAt"`
	ReportID      string             `json:"reportId"`
}
type BackgroundLaunchd struct {
	Label            string                 `json:"label"`
	Program          string                 `json:"program"`
	Checksum         string                 `json:"checksum"`
	DeviceManagement *BackgroundAttribution `json:"device-management,omitempty"`
}

// BackgroundAttribution names the declaration that created a launchd job. The
// device also reports the asset's server token, but a declaration server token
// is an unsalted hash of the payload text, so it is validated on ingest and
// never retained or returned (see serverTokenAttributionKey).
type BackgroundAttribution struct {
	ConfigurationIdentifier string `json:"configuration-identifier"`
	AssetIdentifier         string `json:"asset-identifier"`
}

// serverTokenAttributionKey is dropped by key name, never by inspecting values.
const serverTokenAttributionKey = "asset-server-token"

func projectBackgroundLaunchd(raw json.RawMessage, ingesting bool) (json.RawMessage, bool) {
	var input map[string]json.RawMessage
	if len(raw) > 32<<10 || json.Unmarshal(raw, &input) != nil || input == nil {
		return nil, false
	}
	output := map[string]json.RawMessage{}
	for _, key := range []string{"label", "program", "checksum"} {
		var value *string
		if json.Unmarshal(input[key], &value) != nil || value == nil {
			return nil, false
		}
		output[key] = input[key]
	}
	for key, value := range input {
		switch key {
		case "label", "program", "checksum":
		case "program-arguments":
			if !ingesting {
				return nil, false
			}
			var args []json.RawMessage
			if json.Unmarshal(value, &args) != nil || args == nil || len(args) > 1024 {
				return nil, false
			}
			for _, argument := range args {
				var text *string
				if json.Unmarshal(argument, &text) != nil || text == nil {
					return nil, false
				}
			}
			// Deliberately absent from the safe projection: arguments may contain secrets.
		case "device-management":
			var attribution map[string]json.RawMessage
			if json.Unmarshal(value, &attribution) != nil || attribution == nil {
				return nil, false
			}
			safe := map[string]json.RawMessage{}
			for _, name := range []string{"configuration-identifier", "asset-identifier"} {
				var text *string
				if json.Unmarshal(attribution[name], &text) != nil || text == nil {
					return nil, false
				}
				safe[name] = attribution[name]
			}
			// The device must still report its token (a missing one is a malformed
			// report), but it is not carried into the projection. A document stored
			// before this rule may hold it; reading tolerates it and read.go masks it.
			token, hasToken := attribution[serverTokenAttributionKey]
			if hasToken || ingesting {
				var text *string
				if json.Unmarshal(token, &text) != nil || text == nil {
					return nil, false
				}
			}
			expected := len(safe)
			if hasToken {
				expected++
			}
			if !ingesting && len(attribution) != expected {
				return nil, false
			}
			output[key], _ = json.Marshal(safe)
		default:
			if !ingesting {
				return nil, false
			}
		}
	}
	encoded, err := json.Marshal(output)
	return encoded, err == nil
}
