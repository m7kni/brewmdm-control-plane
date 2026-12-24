package custompref

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Refusals. Every validation error wraps ErrInvalid so a caller can map the
// whole family to one closed response and still branch on the specific cause.
var (
	ErrInvalid        = errors.New("invalid custom preference payload")
	ErrDomainSyntax   = fmt.Errorf("%w: domain is not valid reverse-DNS", ErrInvalid)
	ErrAppleDomain    = fmt.Errorf("%w: com.apple domains are not custom preference domains", ErrInvalid)
	ErrReservedDomain = fmt.Errorf("%w: domain is reserved by this product", ErrInvalid)
	ErrValueType      = fmt.Errorf("%w: value type is not supported", ErrInvalid)
	ErrLimit          = fmt.Errorf("%w: a size or depth bound is exceeded", ErrInvalid)
	ErrEnvelopeKey    = fmt.Errorf("%w: key collides with the profile payload envelope", ErrInvalid)
	ErrEmpty          = fmt.Errorf("%w: the preference dictionary is empty", ErrInvalid)
	ErrDuplicateKey   = fmt.Errorf("%w: duplicate dictionary key", ErrInvalid)
)

// Kind is a property-list value type.
type Kind uint8

const (
	KindString Kind = iota + 1
	KindInteger
	KindReal
	KindBool
	KindArray
	KindDict
	KindDate
	KindData
)

// Value is one typed property-list value. Only the field matching Kind is set.
type Value struct {
	Kind  Kind
	Str   string
	Int   int64
	Real  float64
	Bool  bool
	Array []Value
	Dict  map[string]Value
	Date  time.Time
	Data  []byte
}

// ParseJSON turns the operator's JSON object into a typed dictionary. JSON
// strings, booleans, arrays and objects map to their plist namesakes; a number
// without a fraction or exponent is an integer and any other is a real. null,
// duplicate keys and invalid UTF-8 are refused. The result is validated.
func (v *Validator) ParseJSON(raw []byte) (map[string]Value, error) {
	root, err := v.parseJSONDictionary(raw)
	if err != nil {
		return nil, err
	}
	if err := v.ValidateValues(root); err != nil {
		return nil, err
	}
	return root, nil
}

func (v *Validator) parseJSONDictionary(raw []byte) (map[string]Value, error) {
	if len(raw) == 0 || len(raw) > v.limits.PayloadBytes {
		return nil, fmt.Errorf("%w: JSON document size", ErrLimit)
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("%w: JSON is not valid UTF-8", ErrInvalid)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	first, err := decoder.Token()
	if delim, ok := first.(json.Delim); err != nil || !ok || delim != '{' {
		return nil, fmt.Errorf("%w: the preference dictionary must be a JSON object", ErrInvalid)
	}
	nodes := 0
	root, err := v.parseObject(decoder, 1, &nodes)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: trailing JSON content", ErrInvalid)
	}
	return root, nil
}

// parseObject reads the members of an object whose '{' was already consumed.
// The node budget is enforced while decoding so an oversized document stops
// early instead of being fully materialised first.
func (v *Validator) parseObject(decoder *json.Decoder, depth int, nodes *int) (map[string]Value, error) {
	if depth > v.limits.NestingDepth {
		return nil, fmt.Errorf("%w: nesting depth", ErrLimit)
	}
	result := make(map[string]Value)
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, fmt.Errorf("%w: malformed JSON object", ErrInvalid)
		}
		if _, exists := result[key]; exists {
			return nil, ErrDuplicateKey
		}
		if len(result) >= v.limits.DictionaryKeys {
			return nil, fmt.Errorf("%w: dictionary keys", ErrLimit)
		}
		value, err := v.parseValue(decoder, depth, nodes)
		if err != nil {
			return nil, err
		}
		result[key] = value
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
		return nil, fmt.Errorf("%w: malformed JSON object", ErrInvalid)
	}
	return result, nil
}

func (v *Validator) parseValue(decoder *json.Decoder, depth int, nodes *int) (Value, error) {
	*nodes++
	if *nodes > v.limits.TotalValues {
		return Value{}, fmt.Errorf("%w: total values", ErrLimit)
	}
	token, err := decoder.Token()
	if err != nil {
		return Value{}, fmt.Errorf("%w: malformed JSON", ErrInvalid)
	}
	switch typed := token.(type) {
	case string:
		return Value{Kind: KindString, Str: typed}, nil
	case bool:
		return Value{Kind: KindBool, Bool: typed}, nil
	case json.Number:
		return parseNumber(typed.String())
	case nil:
		return Value{}, fmt.Errorf("%w: null has no property-list type", ErrValueType)
	case json.Delim:
		switch typed {
		case '{':
			dict, err := v.parseObject(decoder, depth+1, nodes)
			return Value{Kind: KindDict, Dict: dict}, err
		case '[':
			if depth+1 > v.limits.NestingDepth {
				return Value{}, fmt.Errorf("%w: nesting depth", ErrLimit)
			}
			items := []Value{}
			for decoder.More() {
				if len(items) >= v.limits.ArrayItems {
					return Value{}, fmt.Errorf("%w: array items", ErrLimit)
				}
				item, err := v.parseValue(decoder, depth+1, nodes)
				if err != nil {
					return Value{}, err
				}
				items = append(items, item)
			}
			if end, err := decoder.Token(); err != nil || end != json.Delim(']') {
				return Value{}, fmt.Errorf("%w: malformed JSON array", ErrInvalid)
			}
			return Value{Kind: KindArray, Array: items}, nil
		}
	}
	return Value{}, fmt.Errorf("%w: malformed JSON", ErrInvalid)
}

func parseNumber(text string) (Value, error) {
	if !strings.ContainsAny(text, ".eE") {
		integer, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return Value{}, fmt.Errorf("%w: integer outside the signed 64-bit range", ErrValueType)
		}
		return Value{Kind: KindInteger, Int: integer}, nil
	}
	number, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsNaN(number) || math.IsInf(number, 0) {
		return Value{}, fmt.Errorf("%w: real is not finite", ErrValueType)
	}
	return Value{Kind: KindReal, Real: number}, nil
}

// ValidateValues checks a payload's preference dictionary: it is non-empty, no
// key collides with the profile envelope, every value has a supported type, and
// the nesting, key, item, string and total-value budgets hold.
func (v *Validator) ValidateValues(values map[string]Value) error {
	return v.validateValues(values, false)
}

type valueBudget struct {
	nodes, dataBytes int
	writing          bool
}

func (v *Validator) validateValues(values map[string]Value, writing bool) error {
	if len(values) == 0 {
		return ErrEmpty
	}
	for key := range values {
		if envelopeKey(key) {
			return ErrEnvelopeKey
		}
	}
	return v.validateDict(values, 1, &valueBudget{writing: writing})
}

func (v *Validator) validateDict(dict map[string]Value, depth int, budget *valueBudget) error {
	if depth > v.limits.NestingDepth {
		return fmt.Errorf("%w: nesting depth", ErrLimit)
	}
	if len(dict) > v.limits.DictionaryKeys {
		return fmt.Errorf("%w: dictionary keys", ErrLimit)
	}
	for key, value := range dict {
		if key == "" || len(key) > v.limits.KeyBytes || !xmlText(key) {
			return fmt.Errorf("%w: dictionary key", ErrInvalid)
		}
		if err := v.validateValue(value, depth, budget); err != nil {
			return err
		}
	}
	return nil
}

func (v *Validator) validateValue(value Value, depth int, budget *valueBudget) error {
	budget.nodes++
	if budget.nodes > v.limits.TotalValues {
		return fmt.Errorf("%w: total values", ErrLimit)
	}
	switch value.Kind {
	case KindString:
		if len(value.Str) > v.limits.StringBytes || !xmlText(value.Str) {
			return fmt.Errorf("%w: string", ErrInvalid)
		}
	case KindInteger, KindBool:
	case KindReal:
		if math.IsNaN(value.Real) || math.IsInf(value.Real, 0) {
			return fmt.Errorf("%w: real is not finite", ErrValueType)
		}
	case KindArray:
		if depth+1 > v.limits.NestingDepth {
			return fmt.Errorf("%w: nesting depth", ErrLimit)
		}
		if len(value.Array) > v.limits.ArrayItems {
			return fmt.Errorf("%w: array items", ErrLimit)
		}
		for _, item := range value.Array {
			if err := v.validateValue(item, depth+1, budget); err != nil {
				return err
			}
		}
	case KindDict:
		return v.validateDict(value.Dict, depth+1, budget)
	case KindDate:
		if budget.writing {
			// The plist writer emits whole UTC seconds. Raw profiles retain
			// their original XML; only a new write could lose precision.
			if _, err := value.Date.UTC().MarshalText(); err != nil || value.Date.Nanosecond() != 0 {
				return fmt.Errorf("%w: date cannot be represented as an RFC 3339 whole second", ErrValueType)
			}
		}
	case KindData:
		if len(value.Data) > v.limits.PayloadBytes-budget.dataBytes {
			return fmt.Errorf("%w: total preference data bytes", ErrLimit)
		}
		budget.dataBytes += len(value.Data)
	default:
		return ErrValueType
	}
	return nil
}

// xmlText admits UTF-8 that survives an XML property-list round trip byte for
// byte: tab and newline only among the controls (a bare carriage return is
// normalised by XML parsers), and no noncharacters.
func xmlText(text string) bool {
	if !utf8.ValidString(text) {
		return false
	}
	for _, r := range text {
		switch {
		case r == '\t' || r == '\n':
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0xfffe || r == 0xffff:
			return false
		}
	}
	return true
}
