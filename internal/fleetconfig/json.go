package fleetconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

var integer = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

func text(s string, maximum int) (string, error) {
	if !utf8.ValidString(s) {
		return "", invalid()
	}
	s = norm.NFC.String(s)
	if len(s) > maximum {
		return "", invalid()
	}
	for _, r := range s {
		// ASCII has control characters but no format characters, and a full
		// static group is ASCII, so only other text needs the table search.
		if unicode.IsControl(r) || r > unicode.MaxASCII && unicode.Is(unicode.Cf, r) || r == '\u034f' {
			return "", invalid()
		}
	}
	return s, nil
}

// parseJSON checks the lexical information encoding/json would otherwise lose:
// duplicate/case-folded members, surrogate escapes, numeric spelling and depth.
func parseJSON(raw []byte) (any, error) {
	return parseJSONWithShape(raw, jsonGeneral)
}

func parseJSONWithShape(raw []byte, shape jsonShape) (any, error) {
	if fleetBoundsErr != nil {
		return nil, failure("unavailable")
	}
	if !utf8.Valid(raw) || bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) || !validSurrogates(raw) {
		return nil, invalid()
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	v, err := parseValue(d, 1, shape)
	if err != nil {
		return nil, invalid()
	}
	if _, err = d.Token(); !errors.Is(err, io.EOF) {
		return nil, invalid()
	}
	return v, nil
}
func parseValue(d *json.Decoder, depth int, shape jsonShape) (any, error) {
	if uint64(depth) > fleetBounds.JSONDepth { // #nosec G115 -- lengths and counts are non-negative.
		return nil, invalid()
	}
	t, e := d.Token()
	if e != nil {
		return nil, e
	}
	switch v := t.(type) {
	case json.Delim:
		switch v {
		case '{':
			m := map[string]any{}
			seen := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return nil, e
				}
				s, ok := k.(string)
				if !ok {
					return nil, invalid()
				}
				s, e = text(s, int(fleetBounds.GeneralStringUTF8Bytes)) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
				if e != nil {
					return nil, e
				}
				fold := asciiFold(s)
				if seen[fold] {
					return nil, invalid()
				}
				seen[fold] = true
				value, e := parseValue(d, depth+1, shape.member(s))
				if e != nil {
					return nil, e
				}
				m[s] = value
			}
			end, e := d.Token()
			if e != nil || end != json.Delim('}') {
				return nil, invalid()
			}
			// Kind can follow spec on the wire. No other resource may
			// claim the editor's exact-string paths.
			if shape == jsonResource && m["kind"] != "MDMEditorProfile" {
				if spec, ok := m["spec"].(map[string]any); ok {
					_, pppc := spec["pppc"]
					_, profileID := spec["profileIdentifier"]
					if pppc || profileID {
						return nil, invalid()
					}
				}
			}
			if shape == jsonResource && m["kind"] != "ProfileAssignment" {
				if spec, ok := m["spec"].(map[string]any); ok {
					if _, pin := spec["payloadIdentifier"]; pin {
						return nil, invalid()
					}
				}
			}
			// Only an exported profile may carry the long base64 member.
			if shape == jsonResource && m["kind"] != "MDMProfile" {
				if spec, ok := m["spec"].(map[string]any); ok {
					if _, content := spec["mobileconfig"]; content {
						return nil, invalid()
					}
				}
			}
			return m, nil
		case '[':
			a := []any{}
			for d.More() {
				v, e := parseValue(d, depth+1, shape.element())
				if e != nil {
					return nil, e
				}
				a = append(a, v)
			}
			end, e := d.Token()
			if e != nil || end != json.Delim(']') {
				return nil, invalid()
			}
			return a, nil
		}
		return nil, invalid()
	case string:
		return shape.stringValue(v)
	case json.Number:
		if !integer.MatchString(string(v)) {
			return nil, invalid()
		}
		return v, nil
	case bool, nil:
		return v, nil
	}
	return nil, invalid()
}
func asciiFold(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 32
		}
		return r
	}, s)
}
func hex4(b []byte) (uint16, bool) {
	if len(b) < 4 {
		return 0, false
	}
	var n uint16
	for _, c := range b[:4] {
		n <<= 4
		switch {
		case c >= '0' && c <= '9':
			n += uint16(c - '0')
		case c >= 'a' && c <= 'f':
			n += uint16(c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			n += uint16(c - 'A' + 10)
		default:
			return 0, false
		}
	}
	return n, true
}
func validSurrogates(b []byte) bool {
	in := false
	for i := 0; i < len(b); i++ {
		if b[i] == '"' {
			in = !in
			continue
		}
		if !in || b[i] != '\\' {
			continue
		}
		i++
		if i >= len(b) {
			return false
		}
		if b[i] != 'u' {
			continue
		}
		n, ok := hex4(b[i+1:])
		if !ok {
			return false
		}
		i += 4
		if n >= 0xdc00 && n <= 0xdfff {
			return false
		}
		if n >= 0xd800 && n <= 0xdbff {
			if i+6 >= len(b) || b[i+1] != '\\' || b[i+2] != 'u' {
				return false
			}
			n, ok = hex4(b[i+3:])
			if !ok || n < 0xdc00 || n > 0xdfff {
				return false
			}
			i += 6
		}
	}
	return true
}
func object(v any, required []string, optional ...string) (map[string]any, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, invalid()
	}
	allowed := map[string]bool{}
	for _, k := range required {
		allowed[k] = true
		if _, ok := m[k]; !ok {
			return nil, invalid()
		}
	}
	for _, k := range optional {
		allowed[k] = true
	}
	for k := range m {
		if !allowed[k] {
			return nil, invalid()
		}
	}
	return m, nil
}
func decodeValue(v any, out any) error {
	if e := checkShape(v, reflect.TypeOf(out).Elem()); e != nil {
		return e
	}
	b, e := json.Marshal(v)
	if e != nil {
		return invalid()
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e = d.Decode(out); e != nil {
		return invalid()
	}
	return nil
}
func decodeClosed(raw []byte, required []string, out any, optional ...string) error {
	v, e := parseJSON(raw)
	if e != nil {
		return e
	}
	if _, e = object(v, required, optional...); e != nil {
		return e
	}
	return decodeValue(v, out)
}

// CanonicalJSON accepts ordered typed objects, never maps. Domain callers must
// canonicalise set-valued arrays and domain field order before encoding. It is a
// lexical encoder, not a substitute for DecodeAndCanonicalize or domain schema
// validation. RawMessage retains caller-supplied object order, but is recursively
// checked for duplicates, invalid text, numbers and depth, then emitted compactly
// with canonical string escaping. Resource.Spec must come from its typed domain
// canonicalizer, rather than directly from operator JSON.
func CanonicalJSON(v any) ([]byte, error) {
	shape := jsonGeneral
	switch v.(type) {
	case Resource, *Resource:
		shape = jsonResource
	case editorProfileSpec, gitAssignmentSpec:
		shape = jsonEditorSpec
	case uploadedProfileSpec:
		shape = jsonUploadedProfileSpec
	}
	if e := ordered(reflect.ValueOf(v), shape); e != nil {
		return nil, e
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(v) != nil {
		return nil, invalid()
	}
	raw := bytes.TrimSuffix(b.Bytes(), []byte{'\n'})
	if _, e := parseJSONWithShape(raw, shape); e != nil {
		return nil, e
	}
	// Re-emit tokens rather than replacing escape substrings: a literal backslash
	// followed by u2028 must remain distinct from the actual Unicode separator.
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var out bytes.Buffer
	if e := canonicalTokens(d, &out, shape); e != nil {
		return nil, e
	}
	return out.Bytes(), nil
}

// checkShape closes encoding/json's null-to-zero and case-insensitive matching
// behavior recursively before it can erase the original token types.
func checkShape(v any, t reflect.Type) error {
	if v == nil {
		return invalid()
	}
	if t.Kind() == reflect.Pointer {
		return checkShape(v, t.Elem())
	}
	if t == reflect.TypeFor[json.RawMessage]() {
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		m, ok := v.(map[string]any)
		if !ok {
			return invalid()
		}
		fields := map[string]reflect.Type{}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if f.PkgPath != "" {
				continue
			}
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			if name == "" {
				name = f.Name
			}
			fields[name] = f.Type
		}
		for key, value := range m {
			ft, ok := fields[key]
			if !ok {
				return invalid()
			}
			if e := checkShape(value, ft); e != nil {
				return e
			}
		}
	case reflect.Slice, reflect.Array:
		a, ok := v.([]any)
		if !ok {
			return invalid()
		}
		for _, x := range a {
			if e := checkShape(x, t.Elem()); e != nil {
				return e
			}
		}
	case reflect.String:
		if _, ok := v.(string); !ok {
			return invalid()
		}
	case reflect.Bool:
		if _, ok := v.(bool); !ok {
			return invalid()
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if _, ok := v.(json.Number); !ok {
			return invalid()
		}
	default:
		return invalid()
	}
	return nil
}

// canonicalString escapes an already-normalised (or opaque) string.
func canonicalString(s string) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(s)
	raw := bytes.TrimSuffix(b.Bytes(), []byte{'\n'})
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+1 < len(raw) {
			if raw[i+1] == 'u' && i+5 < len(raw) && (string(raw[i:i+6]) == `\u2028` || string(raw[i:i+6]) == `\u2029`) {
				r := "\u2028"
				if raw[i+5] == '9' {
					r = "\u2029"
				}
				out = append(out, []byte(r)...)
				i += 5
				continue
			}
			out = append(out, raw[i], raw[i+1])
			i++
			continue
		}
		out = append(out, raw[i])
	}
	return out
}
func canonicalTokens(d *json.Decoder, b *bytes.Buffer, shape jsonShape) error {
	tok, e := d.Token()
	if e != nil {
		return invalid()
	}
	switch v := tok.(type) {
	case json.Delim:
		b.WriteByte(byte(v)) // #nosec G115 -- JSON delimiters are ASCII.
		first := true
		switch v {
		case '{':
			for d.More() {
				if !first {
					b.WriteByte(',')
				}
				first = false
				k, e := d.Token()
				if e != nil {
					return invalid()
				}
				s, ok := k.(string)
				if !ok {
					return invalid()
				}
				s = norm.NFC.String(s)
				b.Write(canonicalString(s))
				b.WriteByte(':')
				if e := canonicalTokens(d, b, shape.member(s)); e != nil {
					return e
				}
			}
		case '[':
			for d.More() {
				if !first {
					b.WriteByte(',')
				}
				first = false
				if e := canonicalTokens(d, b, shape.element()); e != nil {
					return e
				}
			}
		default:
			return invalid()
		}
		end, e := d.Token()
		if e != nil {
			return invalid()
		}
		b.WriteByte(byte(end.(json.Delim))) // #nosec G115 -- JSON delimiters are ASCII.
	case string:
		value, err := shape.stringValue(v)
		if err != nil {
			return err
		}
		b.Write(canonicalString(value))
	case json.Number:
		b.WriteString(string(v))
	case bool:
		if v {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case nil:
		b.WriteString("null")
	default:
		return invalid()
	}
	return nil
}
func ordered(v reflect.Value, shape jsonShape) error {
	if !v.IsValid() {
		return nil
	}
	if v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return nil
		}
		return ordered(v.Elem(), shape)
	}
	if v.Type() == reflect.TypeFor[json.RawMessage]() {
		_, e := parseJSONWithShape(v.Bytes(), shape)
		return e
	}
	switch v.Kind() {
	case reflect.Map:
		return invalid()
	case reflect.String:
		_, e := shape.stringValue(v.String())
		if e != nil {
			return invalid()
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			field := v.Type().Field(i)
			if field.PkgPath != "" {
				continue
			}
			f := v.Field(i)
			name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
			if strings.Contains(options, "omitempty") && (f.IsZero() || (f.Kind() == reflect.Slice && f.Len() == 0)) {
				continue
			}
			if name == "" {
				name = field.Name
			}
			if e := ordered(f, shape.member(name)); e != nil {
				return e
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return nil
		}
		for i := 0; i < v.Len(); i++ {
			if e := ordered(v.Index(i), shape.element()); e != nil {
				return e
			}
		}
	}
	return nil
}
