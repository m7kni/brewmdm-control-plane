package profiles

import "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"

// PPPCEditorField is derived from the pinned generated Apple item table. It
// intentionally exposes availability metadata rather than a handwritten
// service/field allowlist.
type PPPCEditorField struct {
	Path      string           `json:"path"`
	WireKey   string           `json:"wireKey"`
	Title     string           `json:"title"`
	Help      string           `json:"help"`
	ValueType string           `json:"valueType"`
	Required  bool             `json:"required"`
	Default   string           `json:"default,omitempty"`
	Range     []string         `json:"range,omitempty"`
	ArrayItem string           `json:"arrayItem,omitempty"`
	Support   []schema.Support `json:"support"`
}

// PPPCEditorSchema returns a detached descriptor for the PPPC payload editor.
// Browser validation is advisory; Validator remains the save authority.
func PPPCEditorSchema() []PPPCEditorField {
	fields := make([]PPPCEditorField, 0, len(schema.GeneratedPPPCEditorDescriptor.Fields))
	for _, item := range schema.GeneratedPPPCEditorDescriptor.Fields {
		fields = append(fields, PPPCEditorField{
			Path: item.Path, WireKey: item.WireKey, Title: item.Title, Help: item.Help,
			ValueType: item.ValueType, Required: item.Required, Default: item.Default,
			Range: append([]string(nil), item.Range...), ArrayItem: item.ArrayItem,
			Support: cloneEditorSupport(item.Support),
		})
	}
	return fields
}
