package appconfig

import (
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
)

// encoding/xml tokenises the prolog but does not check declaration grammar.
// Accept XML 1.0 in the input encoding and the ordinary Apple plist DTD only.
var xmlDeclaration = regexp.MustCompile(`^version[ \t\r\n]*=[ \t\r\n]*("1\.0"|'1\.0')` +
	`([ \t\r\n]+encoding[ \t\r\n]*=[ \t\r\n]*(?i:"utf-8"|'utf-8'))?` +
	`([ \t\r\n]+standalone[ \t\r\n]*=[ \t\r\n]*("(yes|no)"|'(yes|no)'))?[ \t\r\n]*$`)

const applePublicID = `-//Apple( Computer)?//DTD PLIST 1\.0//EN`
const appleDTD = `https?://www\.apple\.com/DTDs/PropertyList-1\.0\.dtd`

var plistDoctype = regexp.MustCompile(`^<!DOCTYPE[ \t\r\n]+plist[ \t\r\n]+` +
	`(SYSTEM|PUBLIC[ \t\r\n]+("` + applePublicID + `"|'` + applePublicID + `'))` +
	`[ \t\r\n]+("` + appleDTD + `"|'` + appleDTD + `')[ \t\r\n]*>$`)

// Validate tokens rather than decoding into an untyped map: duplicate keys,
// scalar kinds and template strings must survive exactly as authored. Store
// only the dictionary in a standard plist envelope, never a supplied DTD.
func dictionary(input string, limit uint64) ([]byte, error) {
	if uint64(len(input)) > limit {
		return nil, ErrInvalid
	}
	input = strings.TrimPrefix(input, "\ufeff")
	d := xml.NewDecoder(strings.NewReader(input))
	type container struct {
		kind      string
		keys      map[string]bool
		wantValue bool
	}
	var stack []container
	var start, end int64
	var wrapped, doctype bool
	for {
		before := d.InputOffset()
		token, err := d.Token()
		if errors.Is(err, io.EOF) && end != 0 && len(stack) == 0 {
			break
		}
		if err != nil {
			return nil, ErrInvalid
		}
		switch v := token.(type) {
		case xml.ProcInst:
			if before != 0 || v.Target != "xml" || !xmlDeclaration.Match(v.Inst) {
				return nil, ErrInvalid
			}
		case xml.Directive:
			// The decoder replaces comments inside directives with spaces. Check
			// the original bytes in the same BOM-stripped input it reads.
			if doctype || wrapped || end != 0 || len(stack) > 0 || !plistDoctype.MatchString(input[before:d.InputOffset()]) {
				return nil, ErrInvalid
			}
			doctype = true
		case xml.Comment:
		case xml.CharData:
			if strings.TrimSpace(string(v)) != "" {
				return nil, ErrInvalid
			}
		case xml.StartElement:
			kind := v.Name.Local
			if v.Name.Space != "" || end != 0 {
				return nil, ErrInvalid
			}
			if kind == "plist" && len(stack) == 0 && !wrapped {
				if len(v.Attr) > 1 || len(v.Attr) == 1 && (v.Attr[0].Name != (xml.Name{Local: "version"}) || v.Attr[0].Value != "1.0") {
					return nil, ErrInvalid
				}
				wrapped = true
				stack = append(stack, container{kind: kind})
				continue
			}
			if len(v.Attr) != 0 {
				return nil, ErrInvalid
			}
			if len(stack) == 0 || stack[len(stack)-1].kind == "plist" {
				if kind != "dict" {
					return nil, ErrInvalid
				}
				start = before
			} else if parent := &stack[len(stack)-1]; parent.kind == "dict" {
				if !parent.wantValue {
					if kind != "key" {
						return nil, ErrInvalid
					}
					key, ok := scalar(d)
					if !ok || key == "" || parent.keys[key] {
						return nil, ErrInvalid
					}
					parent.keys[key] = true
					parent.wantValue = true
					continue
				}
				parent.wantValue = false
			}
			// Only values count towards delivery depth, not keys or the optional
			// plist wrapper. No template lookup occurs during authoring.
			depth := len(stack) + 1
			if wrapped {
				depth--
			}
			if depth > configvariable.SettingsConfigurationDepth {
				return nil, ErrInvalid
			}
			switch kind {
			case "dict":
				stack = append(stack, container{kind: kind, keys: make(map[string]bool)})
			case "array":
				stack = append(stack, container{kind: kind})
			default:
				text, ok := scalar(d)
				if !ok || !validScalar(kind, text) {
					return nil, ErrInvalid
				}
			}
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, ErrInvalid
			}
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if top.wantValue || top.kind == "plist" && end == 0 {
				return nil, ErrInvalid
			}
			if top.kind == "dict" && (len(stack) == 0 || stack[len(stack)-1].kind == "plist") {
				end = d.InputOffset()
			}
		}
	}
	raw := []byte(`<plist version="1.0">` + input[start:end] + `</plist>`)
	if uint64(len(raw)) > limit {
		clear(raw)
		return nil, ErrInvalid
	}
	return raw, nil
}

func scalar(d *xml.Decoder) (string, bool) {
	var b strings.Builder
	for {
		token, err := d.Token()
		if err != nil {
			return "", false
		}
		switch v := token.(type) {
		case xml.CharData:
			b.Write(v)
		case xml.EndElement:
			return b.String(), true
		default:
			return "", false
		}
	}
}

func validScalar(kind, text string) bool {
	text = strings.TrimSpace(text)
	switch kind {
	case "string":
		return true
	case "true", "false":
		return text == ""
	case "integer":
		_, err := strconv.ParseInt(text, 10, 64)
		return err == nil
	case "real":
		v, err := strconv.ParseFloat(text, 64)
		return err == nil && !math.IsNaN(v) && !math.IsInf(v, 0) && !strings.ContainsAny(text, "_xX")
	case "date":
		_, err := time.Parse(time.RFC3339Nano, text)
		return err == nil
	case "data":
		b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), ""))
		clear(b)
		return err == nil
	default:
		return false
	}
}
