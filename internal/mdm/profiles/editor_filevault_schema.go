package profiles

import (
	"encoding/json"
	"math"
	"slices"
	"strconv"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

type fileVaultEditorField struct {
	PayloadType string           `json:"payloadType"`
	InputKey    string           `json:"inputKey"`
	Path        string           `json:"path"`
	WireKey     string           `json:"wireKey"`
	Title       string           `json:"title"`
	Help        string           `json:"help"`
	ValueType   string           `json:"valueType"`
	Required    bool             `json:"required"`
	Default     string           `json:"default,omitempty"`
	Minimum     string           `json:"minimum,omitempty"`
	Maximum     string           `json:"maximum,omitempty"`
	Range       []string         `json:"range,omitempty"`
	Support     []schema.Support `json:"support"`
	Available   bool             `json:"available"`
	Reason      string           `json:"reason,omitempty"`
}

type fileVaultEditorDescriptor struct {
	AppleRevision string                 `json:"appleRevision"`
	Fields        []fileVaultEditorField `json:"fields"`
}

func fileVaultDescriptor() (fileVaultEditorDescriptor, error) {
	var descriptor fileVaultEditorDescriptor
	// Unmarshal into detached values; neither responses nor callers can mutate
	// the process-wide generated descriptor, including nested support metadata.
	err := json.Unmarshal(schema.GeneratedFileVaultEditorDescriptor, &descriptor)
	return descriptor, err
}

func fileVaultStaticEditorSchema() (map[string]any, error) {
	descriptor, err := fileVaultDescriptor()
	if err != nil {
		return nil, err
	}
	for index := range descriptor.Fields {
		descriptor.Fields[index].Available = true
	}
	return map[string]any{"appleRevision": descriptor.AppleRevision, "payloadTypes": []string{"com.apple.security.pkcs1", "com.apple.security.FDERecoveryKeyEscrow", "com.apple.MCX.FileVault2"}, "mode": []string{"enforce", "escrow_only", "exclude"}, "fields": descriptor.Fields}, nil
}

func fileVaultEditorSchema(target schema.Target) (map[string]any, error) {
	descriptor, err := fileVaultDescriptor()
	if err != nil {
		return nil, err
	}
	for index := range descriptor.Fields {
		field := &descriptor.Fields[index]
		field.Available = true
		if err := schema.ValidateKey(schema.FamilyProfile, field.PayloadType, field.Path, target); err != nil {
			field.Available, field.Reason = false, err.Error()
		}
	}
	return map[string]any{"appleRevision": descriptor.AppleRevision, "target": target, "payloadTypes": []string{"com.apple.security.pkcs1", "com.apple.security.FDERecoveryKeyEscrow", "com.apple.MCX.FileVault2"}, "mode": []string{"enforce", "escrow_only", "exclude"}, "fields": descriptor.Fields}, nil
}

// Generated scalar validation supplements the existing custody and mode rules.
// It is applied before a transaction, not inferred from browser feedback.
func validateFileVaultEditorScalars(fields map[string]json.RawMessage, mode string) error {
	descriptor, err := fileVaultDescriptor()
	if err != nil {
		return ErrInvalidProfile
	}
	for _, field := range descriptor.Fields {
		raw, exists := fields[field.InputKey]
		if !exists {
			if field.Required && (field.InputKey == "location" || mode == "enforce") {
				return ErrInvalidProfile
			}
			continue
		}
		var value any
		if json.Unmarshal(raw, &value) != nil || value == nil {
			return ErrInvalidProfile
		}
		var text string
		switch field.ValueType {
		case "string":
			var ok bool
			text, ok = value.(string)
			if !ok {
				return ErrInvalidProfile
			}
		case "boolean":
			boolean, ok := value.(bool)
			if !ok {
				return ErrInvalidProfile
			}
			text = strconv.FormatBool(boolean)
		case "integer":
			number, ok := value.(float64)
			if !ok || math.Trunc(number) != number {
				return ErrInvalidProfile
			}
			for _, bound := range []struct {
				text string
				min  bool
			}{{field.Minimum, true}, {field.Maximum, false}} {
				if bound.text == "" {
					continue
				}
				limit, err := strconv.ParseFloat(bound.text, 64)
				if err != nil || (bound.min && number < limit) || (!bound.min && number > limit) {
					return ErrInvalidProfile
				}
			}
			text = strconv.FormatFloat(number, 'f', -1, 64)
		default:
			return ErrInvalidProfile
		}
		if len(field.Range) > 0 && !slices.Contains(field.Range, text) {
			return ErrInvalidProfile
		}
	}
	return nil
}
