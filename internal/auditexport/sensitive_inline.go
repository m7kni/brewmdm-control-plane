package auditexport

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// Inline declarations (BMC-0434). The Declarations member of a
// com.apple.declarations profile payload holds base64 declaration JSON, so
// key-name and path masking cannot see inside an item. Every surface decodes
// each item, masks the decoded declaration with its own rules, and shows the
// masked declaration in the item's place. An item that does not decode to a
// JSON object, or is over a bound, is masked whole: the value is never shown
// as the blob it arrived as.
const (
	// MaxInlineDeclarationBytes bounds one item's decoded size.
	MaxInlineDeclarationBytes = 1 << 20
	// MaxInlineDeclarationDepth bounds inline declarations found inside
	// decoded declarations; a deeper one is masked whole.
	MaxInlineDeclarationDepth = 3
)

// SensitiveInline reports whether key, a member of a payload object of
// payloadType, holds inline declarations. Comparison matches SensitivePath.
func SensitiveInline(payloadType, key string) bool {
	keys, found := inlinePaths[strings.ToLower(payloadType)]
	if !found {
		return false
	}
	_, inline := keys[normalizeKey(key)]
	return inline
}

var errInlineDeclaration = errors.New("inline declaration does not decode to a JSON object")

// DecodeInlineDeclaration decodes one inline declaration item: a base64
// string (standard or URL alphabet, padded or not, whitespace ignored) holding
// one JSON object. An object item is returned as it is. Anything else, an
// item over MaxInlineDeclarationBytes decoded, or text after the object, is
// not decodable, and the caller masks the item whole.
func DecodeInlineDeclaration(item any) (map[string]any, bool) {
	switch typed := item.(type) {
	case map[string]any:
		return typed, true
	case string:
		decoded, err := decodeInlineText(typed)
		if err != nil {
			return nil, false
		}
		return decoded, true
	}
	return nil, false
}

func decodeInlineText(text string) (map[string]any, error) {
	if len(text) > MaxInlineDeclarationBytes*2 {
		return nil, errInlineDeclaration
	}
	compact := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, text)
	var raw []byte
	var err error
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err = encoding.DecodeString(compact); err == nil {
			break
		}
	}
	if err != nil || len(raw) == 0 || len(raw) > MaxInlineDeclarationBytes {
		return nil, errInlineDeclaration
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, errInlineDeclaration
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errInlineDeclaration
	}
	object, ok := value.(map[string]any)
	if !ok || object == nil {
		return nil, errInlineDeclaration
	}
	return object, nil
}

// MaskInlineDeclarations returns the replacement for the value under an
// inline-declaration member, and whether anything in it was masked. Each item
// of an array is decoded and handed to maskDecoded, which masks it in place
// and reports whether it masked anything; the masked object replaces the
// item. An item that does not decode, a value that is not an array and
// anything past MaxInlineDeclarationDepth is replaced by placeholder whole.
// depth is 0 for the declaration the surface holds.
func MaskInlineDeclarations(value any, placeholder string, depth int, maskDecoded func(object map[string]any, depth int) bool) (any, bool) {
	items, isArray := value.([]any)
	if !isArray || depth >= MaxInlineDeclarationDepth {
		return placeholder, true
	}
	masked := false
	replaced := make([]any, len(items))
	for index, item := range items {
		object, ok := DecodeInlineDeclaration(item)
		if !ok {
			replaced[index], masked = placeholder, true
			continue
		}
		if maskDecoded(object, depth+1) {
			masked = true
		}
		replaced[index] = object
	}
	return replaced, masked
}
