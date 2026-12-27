package httpapi

import (
	"encoding"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/scim"
)

// Use the same exported fields and JSON tags as the handler. This is for
// ordinary response structs only. Give custom encoders and map envelopes
// their own schemas at the call site.
func dtoSchema[T any]() map[string]any { return wireSchema(reflect.TypeFor[T]()) }

func wireSchema(t reflect.Type) map[string]any {
	// The same encoded scope occurs in status and in each preview assignment.
	if t == reflect.TypeFor[scim.MappingScope]() {
		return accessScopeSchema()
	}
	if t == reflect.TypeFor[time.Time]() {
		return map[string]any{"type": "string", "format": "date-time"}
	}
	if t == reflect.TypeFor[json.RawMessage]() {
		return map[string]any{"description": "Embedded JSON value."}
	}
	if t.Kind() == reflect.Pointer {
		return map[string]any{"anyOf": []any{wireSchema(t.Elem()), map[string]any{"type": "null"}}}
	}
	if t.Implements(reflect.TypeFor[encoding.TextMarshaler]()) {
		return map[string]any{"type": "string"}
	}
	switch t.Kind() {
	case reflect.Struct:
		fields := map[string]any{}
		var required []string
		for f := range t.Fields() {
			if !f.IsExported() {
				continue
			}
			name, options, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "-" {
				continue
			}
			schema := wireSchema(f.Type)
			if name == "" && f.Anonymous && f.Type.Kind() == reflect.Struct {
				embedded, _ := schema["properties"].(map[string]any)
				maps.Copy(fields, embedded)
				keys, _ := schema["required"].([]string)
				required = append(required, keys...)
				continue
			}
			if name == "" {
				name = f.Name
			}
			opts := strings.Split(options, ",")
			if slices.Contains(opts, "string") {
				schema = map[string]any{"type": "string"}
			}
			fields[name] = schema
			if !slices.Contains(opts, "omitempty") && !slices.Contains(opts, "omitzero") {
				required = append(required, name)
			}
		}
		obj := map[string]any{"type": "object", "properties": fields}
		if len(required) > 0 {
			obj["required"] = required
		}
		return obj
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 {
			return map[string]any{"type": []string{"string", "null"}, "contentEncoding": "base64"}
		}
		return map[string]any{"type": []string{"array", "null"}, "items": wireSchema(t.Elem())}
	case reflect.Array:
		return map[string]any{"type": "array", "items": wireSchema(t.Elem()), "minItems": t.Len(), "maxItems": t.Len()}
	case reflect.Map:
		return map[string]any{"type": []string{"object", "null"}, "additionalProperties": wireSchema(t.Elem())}
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Float32, reflect.Float64:
		return map[string]any{"type": "number"}
	case reflect.Interface:
		return map[string]any{"description": "Arbitrary JSON value."}
	default:
		return map[string]any{"type": "integer"}
	}
}

func wireObject(fields map[string]any) map[string]any {
	return map[string]any{"type": "object", "properties": fields, "required": slices.Sorted(maps.Keys(fields))}
}
