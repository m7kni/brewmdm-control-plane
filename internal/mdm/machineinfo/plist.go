package machineinfo

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"math/big"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const appleDoctype = `DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"`

type plistValue struct {
	kind, text string
	dataDigest [32]byte
	dict       map[string]plistValue
}
type xmlReader struct {
	d            *xml.Decoder
	b            budgets
	tokens, keys int
}

func (r *xmlReader) next() (xml.Token, error) {
	t, e := r.d.Token()
	if e != nil {
		if errors.Is(e, io.EOF) {
			return nil, io.EOF
		}
		return nil, ErrInvalidDocument
	}
	r.tokens++
	if r.tokens > r.b.XMLTokens {
		return nil, errBudget()
	}
	return t, nil
}
func whitespace(t xml.CharData) bool { return len(bytes.TrimSpace(t)) == 0 }
func bare(s xml.StartElement) bool   { return s.Name.Space == "" && len(s.Attr) == 0 }
func (r *xmlReader) significant() (xml.Token, error) {
	for {
		t, e := r.next()
		if e != nil {
			return nil, e
		}
		switch x := t.(type) {
		case xml.CharData:
			if whitespace(x) {
				continue
			}
		case xml.Comment:
			continue
		}
		return t, nil
	}
}
func (r *xmlReader) value(s xml.StartElement, depth int) (plistValue, error) {
	if depth > r.b.XMLDepth {
		return plistValue{}, errBudget()
	}
	if !bare(s) {
		return plistValue{}, ErrInvalidDocument
	}
	v := plistValue{kind: s.Name.Local}
	switch v.kind {
	case "dict":
		v.dict = map[string]plistValue{}
		for {
			token, e := r.significant()
			if e != nil {
				return v, ErrInvalidDocument
			}
			if end, ok := token.(xml.EndElement); ok {
				if end.Name != s.Name {
					return v, ErrInvalidDocument
				}
				return v, nil
			}
			key, ok := token.(xml.StartElement)
			if !ok || key.Name.Local != "key" || !bare(key) {
				return v, ErrInvalidDocument
			}
			k, e := r.scalar(key, depth+1, r.b.KeyBytes)
			if e != nil {
				return v, e
			}
			if _, exists := v.dict[k]; exists {
				return v, ErrInvalidDocument
			}
			r.keys++
			if r.keys > r.b.DictionaryKeys {
				return v, errBudget()
			}
			token, e = r.significant()
			if e != nil {
				return v, ErrInvalidDocument
			}
			start, ok := token.(xml.StartElement)
			if !ok {
				return v, ErrInvalidDocument
			}
			child, e := r.value(start, depth+1)
			if e != nil {
				return v, e
			}
			v.dict[k] = child
		}
	case "array":
		for {
			token, e := r.significant()
			if e != nil {
				return v, ErrInvalidDocument
			}
			if end, ok := token.(xml.EndElement); ok {
				if end.Name != s.Name {
					return v, ErrInvalidDocument
				}
				return v, nil
			}
			start, ok := token.(xml.StartElement)
			if !ok {
				return v, ErrInvalidDocument
			}
			if _, e = r.value(start, depth+1); e != nil {
				return v, e
			}
		}
	case "string", "integer", "real", "date", "data", "true", "false":
		text, e := r.scalar(s, depth, r.b.UnknownScalarBytes)
		if e != nil {
			return v, e
		}
		v.text = text
		switch v.kind {
		case "integer":
			if _, ok := new(big.Int).SetString(strings.TrimSpace(text), 10); !ok {
				return v, ErrInvalidDocument
			}
		case "real":
			if _, e := strconv.ParseFloat(strings.TrimSpace(text), 64); e != nil {
				return v, ErrInvalidDocument
			}
		case "date":
			if _, e := time.Parse(time.RFC3339, strings.TrimSpace(text)); e != nil {
				return v, ErrInvalidDocument
			}
		case "data":
			data := strings.Map(func(r rune) rune {
				if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
					return -1
				}
				return r
			}, text)
			decoded, e := base64.StdEncoding.Strict().DecodeString(data)
			if e != nil {
				return v, ErrInvalidDocument
			}
			v.dataDigest = sha256.Sum256(decoded)
			clear(decoded)
		case "true", "false":
			if len(text) != 0 {
				return v, ErrInvalidDocument
			}
		}
		return v, nil
	}
	return v, ErrInvalidDocument
}
func (r *xmlReader) scalar(s xml.StartElement, depth, maxBytes int) (string, error) {
	if depth > r.b.XMLDepth {
		return "", errBudget()
	}
	var b strings.Builder
	for {
		t, e := r.next()
		if e != nil {
			return "", ErrInvalidDocument
		}
		switch x := t.(type) {
		case xml.EndElement:
			if x.Name != s.Name {
				return "", ErrInvalidDocument
			}
			return b.String(), nil
		case xml.CharData:
			if len(x) > maxBytes-b.Len() {
				return "", errBudget()
			}
			b.Write(x)
		default:
			return "", ErrInvalidDocument
		}
	}
}

type documentObservations struct {
	metadata Metadata
	setup    SetupObservations
}

func parseDocument(raw []byte, b budgets) (string, string, documentObservations, error) {
	var empty documentObservations
	fields, e := parsePlistFields(raw, b)
	if e != nil {
		return "", "", empty, e
	}
	required := func(key string, maxBytes int, identity bool) (string, error) {
		v, ok := fields[key]
		if !ok || v.kind != "string" || len(v.text) == 0 {
			return "", ErrInvalidDocument
		}
		if len(v.text) > maxBytes {
			return "", errBudget()
		}
		if identity {
			for _, c := range []byte(v.text) {
				if c < 0x21 || c > 0x7e {
					return "", ErrInvalidDocument
				}
			}
		}
		return v.text, nil
	}
	serial, e := required("SERIAL", b.SerialBytes, true)
	if e != nil {
		return "", "", empty, e
	}
	udid, e := required("UDID", b.UDIDBytes, true)
	if e != nil {
		return "", "", empty, e
	}
	product, e := required("PRODUCT", b.ProductBytes, false)
	if e != nil {
		return "", "", empty, e
	}
	version, e := required("VERSION", b.VersionBytes, false)
	if e != nil {
		return "", "", empty, e
	}
	metadata := Metadata{Product: product, Version: version, Source: "MachineInfo", OSVersionApplicability: OSVersionApplicabilityUnknown}
	if _, present := fields["OS_VERSION"]; present {
		os, e := required("OS_VERSION", b.OSVersionBytes, false)
		if e != nil || !validVersion(os) {
			if e != nil {
				return "", "", empty, e
			}
			return "", "", empty, ErrInvalidDocument
		}
		metadata.OSVersion = os
	}
	optional := map[string]string{"SUPPLEMENTAL_BUILD_VERSION": "string", "SUPPLEMENTAL_OS_VERSION_EXTRA": "string", "IMEI": "string", "MEID": "string", "LANGUAGE": "string", "MDM_CAN_REQUEST_SOFTWARE_UPDATE": "true|false", "PAIRING_TOKEN": "data", "SOFTWARE_UPDATE_DEVICE_ID": "string", "MDM_CAN_REQUEST_PSSO_CONFIG": "true|false", "MANDATORY_SOFTWARE_UPDATE_REQUIRED": "true|false"}
	for k, kind := range optional {
		if v, ok := fields[k]; ok && v.kind != kind && (kind != "true|false" || (v.kind != "true" && v.kind != "false")) {
			return "", "", empty, ErrInvalidDocument
		}
	}
	optionalBool := func(key string) OptionalBool {
		v, present := fields[key]
		return OptionalBool{Present: present, Value: v.kind == "true"}
	}
	deviceID, present := fields["SOFTWARE_UPDATE_DEVICE_ID"]
	pairing, hasPairing := fields["PAIRING_TOKEN"]
	setup := SetupObservations{
		WatchPairingTokenPresent: hasPairing, WatchPairingTokenDigest: pairing.dataDigest,
		CanRequestSoftwareUpdate:        optionalBool("MDM_CAN_REQUEST_SOFTWARE_UPDATE"),
		SoftwareUpdateDeviceID:          OptionalString{Present: present, Value: deviceID.text},
		MandatorySoftwareUpdateRequired: optionalBool("MANDATORY_SOFTWARE_UPDATE_REQUIRED"),
		CanRequestPSSOConfig:            optionalBool("MDM_CAN_REQUEST_PSSO_CONFIG"),
	}
	return serial, udid, documentObservations{metadata: metadata, setup: setup}, nil
}

func parsePlistFields(raw []byte, b budgets) (map[string]plistValue, error) {
	if len(raw) > b.PlistBytes {
		return nil, errBudget()
	}
	// No entity declarations or references, including custom/internal entities.
	// encoding/xml never fetches directives; recognize only the fixed public DTD.
	if !utf8.Valid(raw) || bytes.Contains(raw, []byte{'&'}) {
		return nil, ErrInvalidDocument
	}
	r := &xmlReader{d: xml.NewDecoder(bytes.NewReader(raw)), b: b}
	fields, e := readPlistDictionary(r)
	if r.tokens > b.XMLTokens {
		return nil, errBudget()
	}
	return fields, e
}

func readPlistDictionary(r *xmlReader) (map[string]plistValue, error) {
	seenDecl, seenDTD := false, false
	var start xml.StartElement
	for {
		token, e := r.next()
		if e != nil {
			return nil, ErrInvalidDocument
		}
		switch x := token.(type) {
		case xml.CharData:
			if !whitespace(x) {
				return nil, ErrInvalidDocument
			}
		case xml.Comment:
		case xml.ProcInst:
			if seenDecl || seenDTD || r.tokens != 1 || x.Target != "xml" || !validXMLDeclaration(x.Inst) {
				return nil, ErrInvalidDocument
			}
			seenDecl = true
			// encoding/xml exposes PI data without enforcing declaration grammar.
		case xml.Directive:
			if seenDTD || strings.Join(strings.Fields(string(x)), " ") != appleDoctype {
				return nil, ErrInvalidDocument
			}
			seenDTD = true
		case xml.StartElement:
			start = x
		default:
			return nil, ErrInvalidDocument
		}
		if start.Name.Local != "" {
			break
		}
	}
	if start.Name.Space != "" || start.Name.Local != "plist" || len(start.Attr) != 1 || start.Attr[0].Name.Space != "" || start.Attr[0].Name.Local != "version" || start.Attr[0].Value != "1.0" {
		return nil, ErrInvalidDocument
	}
	token, e := r.significant()
	if e != nil {
		return nil, ErrInvalidDocument
	}
	dict, ok := token.(xml.StartElement)
	if !ok || dict.Name.Local != "dict" {
		return nil, ErrInvalidDocument
	}
	value, e := r.value(dict, 2)
	if e != nil {
		return nil, e
	}
	token, e = r.significant()
	if e != nil {
		return nil, ErrInvalidDocument
	}
	end, ok := token.(xml.EndElement)
	if !ok || end.Name != start.Name {
		return nil, ErrInvalidDocument
	}
	if _, e = r.significant(); !errors.Is(e, io.EOF) {
		return nil, ErrInvalidDocument
	}
	return value.dict, nil
}

// XMLDecl's ordered pseudo-attributes are not general XML attributes. Admit
// XML 1.0 with optional UTF-8 encoding and yes/no standalone, using XML S/Eq
// and matching quotes exactly. The optional declaration must be the first token.
func validXMLDeclaration(inst []byte) bool {
	rest, value, ok := declarationValue(string(inst), "version")
	if !ok || value != "1.0" {
		return false
	}
	encoding, standalone := false, false
	for len(rest) > 0 {
		spaced := strings.TrimLeft(rest, " \t\r\n")
		if len(spaced) == len(rest) {
			return false
		} // S before each optional field.
		rest = spaced
		if rest == "" {
			return true
		}
		if !encoding && !standalone && strings.HasPrefix(rest, "encoding") {
			rest, value, ok = declarationValue(rest, "encoding")
			if !ok || !strings.EqualFold(value, "UTF-8") {
				return false
			}
			encoding = true
		} else if !standalone && strings.HasPrefix(rest, "standalone") {
			rest, value, ok = declarationValue(rest, "standalone")
			if !ok || (value != "yes" && value != "no") {
				return false
			}
			standalone = true
		} else {
			return false
		}
	}
	return true
}
func declarationValue(s, name string) (rest, value string, ok bool) {
	s, ok = strings.CutPrefix(s, name)
	if !ok {
		return "", "", false
	}
	s = strings.TrimLeft(s, " \t\r\n")
	s, ok = strings.CutPrefix(s, "=")
	if !ok {
		return "", "", false
	}
	s = strings.TrimLeft(s, " \t\r\n")
	if len(s) == 0 || (s[0] != '\'' && s[0] != '"') {
		return "", "", false
	}
	end := strings.IndexByte(s[1:], s[0])
	if end < 0 {
		return "", "", false
	}
	return s[end+2:], s[1 : end+1], true
}

func validVersion(s string) bool {
	if len(s) == 0 {
		return false
	}
	digit := false
	for _, c := range s {
		if c >= '0' && c <= '9' {
			digit = true
			continue
		}
		if c != '.' || !digit {
			return false
		}
		digit = false
	}
	return digit
}

// Only private, independently authenticated context can establish applicability.
// There is deliberately no production caller or exported context input.
func requireIntroducedOSVersion(m Metadata, platform string, major int) error {
	introduced := false
	switch platform {
	case "macOS":
		introduced = major >= 14
	case "iOS", "tvOS":
		introduced = major >= 17
	}
	if introduced && m.OSVersion == "" {
		return ErrInvalidDocument
	}
	return nil
}
