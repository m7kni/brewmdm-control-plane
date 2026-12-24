package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// browserAuthLimits carries the generated protocol bounds of a browser
// session's paired credentials.
type browserAuthLimits struct {
	GeneralSessionTokenBytes     uint64
	GeneralSessionCSRFTokenBytes uint64
}

func generatedBrowserAuthLimits() browserAuthLimits {
	return browserAuthLimits{
		GeneralSessionTokenBytes:     browserauth.BrowserAuthGeneralSessionTokenBytes,
		GeneralSessionCSRFTokenBytes: browserauth.BrowserAuthGeneralSessionCsrfTokenBytes,
	}
}

func exactSingletonHeader(request *http.Request, name, expected string) bool {
	values := request.Header.Values(name)
	return len(values) == 1 && values[0] == expected && !strings.Contains(values[0], ",")
}

func validHTTPSOrigin(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.Port() != "443" && parsed.User == nil && parsed.Path == "" && parsed.RawQuery == "" && parsed.Fragment == "" && parsed.String() == value
}

// A zero remaining duration leaves Expires as the only cookie deadline.
func setSessionCookies(writer http.ResponseWriter, credentials auth.SessionCredentials, expiry time.Time, remaining time.Duration) {
	maxAge := int((remaining + time.Second - 1) / time.Second)
	sessionCookie := &http.Cookie{
		Name:     "__Host-brewmdm-session",
		Value:    base64.RawURLEncoding.EncodeToString(credentials.SessionToken),
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Expires:  expiry.UTC(),
		MaxAge:   maxAge,
	}
	//nolint:gosec // The CSRF cookie must remain script-readable by the frozen browser contract.
	csrfCookie := &http.Cookie{
		Name:     "__Host-brewmdm-csrf",
		Value:    base64.RawURLEncoding.EncodeToString(credentials.CSRFToken),
		Path:     "/",
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		Expires:  expiry.UTC(),
		MaxAge:   maxAge,
	}
	http.SetCookie(writer, sessionCookie)
	http.SetCookie(writer, csrfCookie)
}

func writeNoStoreJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Cache-Control", "no-store")
	requestID := ensureRequestID(writer)
	value = addFailureMetadata(status, requestID, value)
	writeJSON(writer, status, value)
}

var (
	errInvalidRequest       = errors.New("invalid browser request")
	errInvalidSessionResult = errors.New("invalid authentication result")
)

func writeFailure(writer http.ResponseWriter, failures FailureSet) {
	failure := ResolveFailure(failures)
	attributeResolvedFailure(writer, failures, failure)
	payload := map[string]any{
		"error":     failure.PublicCode,
		"cause":     failure.Cause,
		"retryable": failure.Retryable,
		"requestId": ensureRequestID(writer),
	}
	if failure.Parameter != "" {
		payload["parameter"] = failure.Parameter
	}
	writeNoStoreJSON(writer, failure.Status, payload)
}

func decodeCanonicalUUID(raw json.RawMessage) (string, bool) {
	value, ok := decodeJSONString(raw)
	return value, ok && canonicalUUID(value)
}

func canonicalUUID(value string) bool { return canonicalid.Valid(value) }

type strictKind uint8

const (
	strictString strictKind = iota + 1
	strictNumber
	strictBoolean
	strictObjectKind
	strictNullableObjectKind
	strictStringArray
	strictNumberArray
	strictJSONObject
	strictNullableString
	strictNullableNumber
	strictObjectArray
)

type strictRule struct {
	kind   strictKind
	object strictObject
}

type strictObject struct {
	fields   map[string]strictRule
	required map[string]struct{}
}

var emptyObject = strictObject{fields: map[string]strictRule{}, required: map[string]struct{}{}}

func required(values ...string) map[string]struct{} {
	result := make(map[string]struct{}, len(values))
	for _, value := range values {
		result[value] = struct{}{}
	}
	return result
}

func decodeStrictObject(input []byte, schema strictObject) (map[string]json.RawMessage, error) {
	return decodeStrictObjectWithDepth(input, schema, 0)
}

func decodeStrictObjectWithDepth(input []byte, schema strictObject, maximumDepth uint64) (map[string]json.RawMessage, error) {
	if err := validateRawJSONEncoding(input); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.UseNumber()
	result, err := decodeStrictObjectDecoder(decoder, schema, 1, maximumDepth)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing JSON data")
	}
	return result, nil
}

func decodeStrictObjectDecoder(decoder *json.Decoder, schema strictObject, depth, maximumDepth uint64) (map[string]json.RawMessage, error) {
	if maximumDepth != 0 && depth > maximumDepth {
		return nil, errors.New("JSON nesting is too deep")
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if delimiter, ok := token.(json.Delim); !ok || delimiter != '{' {
		return nil, errors.New("expected JSON object")
	}
	result := make(map[string]json.RawMessage, len(schema.fields))
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		key, ok := token.(string)
		if !ok {
			return nil, errors.New("expected JSON object key")
		}
		if _, duplicate := result[key]; duplicate {
			return nil, fmt.Errorf("duplicate JSON key %q", key)
		}
		rule, known := schema.fields[key]
		if !known {
			return nil, fmt.Errorf("unknown JSON key %q", key)
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, err
		}
		if err := validateStrictValue(raw, rule, depth, maximumDepth); err != nil {
			return nil, err
		}
		result[key] = raw
	}
	if token, err := decoder.Token(); err != nil {
		return nil, err
	} else if delimiter, ok := token.(json.Delim); !ok || delimiter != '}' {
		return nil, errors.New("expected JSON object close")
	}
	for key := range schema.required {
		if _, present := result[key]; !present {
			return nil, fmt.Errorf("missing JSON key %q", key)
		}
	}
	return result, nil
}

func validateStrictValue(raw json.RawMessage, rule strictRule, depth, maximumDepth uint64) error {
	switch rule.kind {
	case strictString:
		if _, ok := decodeJSONString(raw); !ok {
			return errors.New("expected JSON string")
		}
	case strictNumber:
		if len(raw) == 0 || (raw[0] != '-' && (raw[0] < '0' || raw[0] > '9')) {
			return errors.New("expected JSON number")
		}
		var number json.Number
		if err := json.Unmarshal(raw, &number); err != nil {
			return err
		}
	case strictBoolean:
		if !bytes.Equal(raw, []byte("true")) && !bytes.Equal(raw, []byte("false")) {
			return errors.New("expected JSON boolean")
		}
	case strictObjectKind:
		if _, err := decodeStrictObjectWithDepthAt(raw, rule.object, depth+1, maximumDepth); err != nil {
			return err
		}
	case strictNullableObjectKind:
		if bytes.Equal(raw, []byte("null")) {
			return nil
		}
		if _, err := decodeStrictObjectWithDepthAt(raw, rule.object, depth+1, maximumDepth); err != nil {
			return err
		}
	case strictStringArray:
		var values []json.RawMessage
		if err := json.Unmarshal(raw, &values); err != nil || values == nil {
			return errors.New("expected JSON string array")
		}
		for _, value := range values {
			if _, ok := decodeJSONString(value); !ok {
				return errors.New("expected JSON string array")
			}
		}
	case strictNumberArray:
		var values []json.RawMessage
		if err := json.Unmarshal(raw, &values); err != nil || values == nil {
			return errors.New("expected JSON number array")
		}
		for _, value := range values {
			if err := validateStrictValue(value, strictRule{kind: strictNumber}, depth+1, maximumDepth); err != nil {
				return errors.New("expected JSON number array")
			}
		}
	case strictObjectArray:
		var values []json.RawMessage
		if err := json.Unmarshal(raw, &values); err != nil || values == nil {
			return errors.New("expected JSON object array")
		}
		for _, value := range values {
			if _, err := decodeStrictObjectWithDepthAt(value, rule.object, depth+2, maximumDepth); err != nil {
				return err
			}
		}
	case strictNullableNumber:
		if !bytes.Equal(raw, []byte("null")) {
			return validateStrictValue(raw, strictRule{kind: strictNumber}, depth, maximumDepth)
		}
	case strictJSONObject:
		var value map[string]json.RawMessage
		if err := json.Unmarshal(raw, &value); err != nil || value == nil {
			return errors.New("expected JSON object")
		}
	case strictNullableString:
		if !bytes.Equal(raw, []byte("null")) {
			if _, ok := decodeJSONString(raw); !ok {
				return errors.New("expected nullable JSON string")
			}
		}
	default:
		return errors.New("invalid strict JSON schema")
	}
	return nil
}

func validateRawJSONEncoding(input []byte) error {
	if !utf8.Valid(input) {
		return errors.New("JSON text is not UTF-8")
	}
	for offset := 0; offset < len(input); offset++ {
		if input[offset] != '"' {
			continue
		}
		end, err := validateJSONStringEncoding(input, offset+1)
		if err != nil {
			return err
		}
		offset = end
	}
	return nil
}

func validateJSONStringEncoding(input []byte, offset int) (int, error) {
	for offset < len(input) {
		switch input[offset] {
		case '"':
			return offset, nil
		case '\\':
			if offset+1 >= len(input) {
				return 0, errors.New("unterminated JSON escape")
			}
			if input[offset+1] != 'u' {
				offset += 2
				continue
			}
			unit, ok := decodeJSONHexQuad(input, offset+2)
			if !ok {
				return 0, errors.New("invalid JSON Unicode escape")
			}
			switch {
			case unit >= 0xd800 && unit <= 0xdbff:
				if offset+12 > len(input) || input[offset+6] != '\\' || input[offset+7] != 'u' {
					return 0, errors.New("unpaired JSON high surrogate")
				}
				low, ok := decodeJSONHexQuad(input, offset+8)
				if !ok || low < 0xdc00 || low > 0xdfff {
					return 0, errors.New("unpaired JSON high surrogate")
				}
				offset += 12
			case unit >= 0xdc00 && unit <= 0xdfff:
				return 0, errors.New("unpaired JSON low surrogate")
			default:
				offset += 6
			}
		default:
			_, width := utf8.DecodeRune(input[offset:])
			offset += width
		}
	}
	return 0, errors.New("unterminated JSON string")
}

func decodeJSONHexQuad(input []byte, offset int) (uint16, bool) {
	if offset+4 > len(input) {
		return 0, false
	}
	var value uint16
	for _, character := range input[offset : offset+4] {
		digit, ok := jsonHexDigit(character)
		if !ok {
			return 0, false
		}
		value = value<<4 | digit
	}
	return value, true
}

func jsonHexDigit(character byte) (uint16, bool) {
	switch {
	case character >= '0' && character <= '9':
		return uint16(character - '0'), true
	case character >= 'a' && character <= 'f':
		return uint16(character-'a') + 10, true
	case character >= 'A' && character <= 'F':
		return uint16(character-'A') + 10, true
	default:
		return 0, false
	}
}

func decodeStrictObjectWithDepthAt(input []byte, schema strictObject, depth, maximumDepth uint64) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.UseNumber()
	result, err := decodeStrictObjectDecoder(decoder, schema, depth, maximumDepth)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing JSON data")
	}
	return result, nil
}

func decodeJSONString(raw json.RawMessage) (string, bool) {
	if len(raw) < 2 || raw[0] != '"' {
		return "", false
	}
	var value string
	return value, json.Unmarshal(raw, &value) == nil
}
