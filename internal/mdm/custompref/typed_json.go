package custompref

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var escapePointerToken = strings.NewReplacer("~", "~0", "/", "~1")

// ParseTypedJSON admits the legacy values object and an optional, separate
// object of type annotations for values JSON cannot express. Its keys are JSON
// Pointers into values; only date (UTC RFC 3339 whole seconds) and data (padded
// standard base64) are supported. Each annotation must match one string leaf.
// A nil annotation document is exactly the legacy ParseJSON contract.
func (v *Validator) ParseTypedJSON(raw, annotations []byte) (map[string]Value, error) {
	if annotations == nil {
		return v.ParseJSON(raw)
	}
	if len(raw) > v.limits.PayloadBytes || len(annotations) > v.limits.PayloadBytes-len(raw) {
		return nil, fmt.Errorf("%w: values and annotations document size", ErrLimit)
	}
	root, err := v.parseJSONDictionary(raw)
	if err != nil {
		return nil, err
	}
	entries, err := v.parseJSONDictionary(annotations)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: empty type annotations", ErrValueType)
	}
	types := make(map[string]string, len(entries))
	for key, value := range entries {
		if !strings.HasPrefix(key, "/") || value.Kind != KindString || (value.Str != "date" && value.Str != "data") {
			return nil, fmt.Errorf("%w: invalid type annotation", ErrValueType)
		}
		types[key] = value.Str
	}
	if _, err := v.annotateValue(Value{Kind: KindDict, Dict: root}, "", types); err != nil {
		return nil, err
	}
	if len(types) != 0 {
		return nil, fmt.Errorf("%w: type annotation does not address a preference value", ErrValueType)
	}
	if err := v.ValidateValues(root); err != nil {
		return nil, err
	}
	return root, nil
}

func (v *Validator) annotateValue(value Value, path string, types map[string]string) (Value, error) {
	if len(types) == 0 {
		return value, nil
	}
	if kind, ok := types[path]; ok {
		delete(types, path)
		if value.Kind != KindString {
			return Value{}, fmt.Errorf("%w: typed value must be a string", ErrValueType)
		}
		switch kind {
		case "date":
			date, err := time.Parse(time.RFC3339, value.Str)
			if err != nil || date.UTC().Format(time.RFC3339) != value.Str {
				return Value{}, fmt.Errorf("%w: date must be an RFC 3339 UTC whole second", ErrValueType)
			}
			return Value{Kind: KindDate, Date: date}, nil
		case "data":
			data, err := base64.StdEncoding.Strict().DecodeString(value.Str)
			if err != nil || base64.StdEncoding.EncodeToString(data) != value.Str {
				return Value{}, fmt.Errorf("%w: data must be canonical standard base64", ErrValueType)
			}
			return Value{Kind: KindData, Data: data}, nil
		}
	}
	switch value.Kind {
	case KindDict:
		for key, child := range value.Dict {
			if key == "" || len(key) > v.limits.KeyBytes || !xmlText(key) {
				return Value{}, fmt.Errorf("%w: dictionary key", ErrInvalid)
			}
			converted, err := v.annotateValue(child, path+"/"+escapePointerToken.Replace(key), types)
			if err != nil {
				return Value{}, err
			}
			value.Dict[key] = converted
		}
	case KindArray:
		for index, child := range value.Array {
			converted, err := v.annotateValue(child, path+"/"+strconv.Itoa(index), types)
			if err != nil {
				return Value{}, err
			}
			value.Array[index] = converted
		}
	}
	return value, nil
}
