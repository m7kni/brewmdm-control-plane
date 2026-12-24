package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"strings"
	"unicode/utf8"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

const mdmDeclarationPayloadBytes = 32768

// mdmDeclarationAssetBytes is the largest file the JSON save carries: the
// declarationAssetBytes limit in api/admin-api-limits.v1.json. A larger file
// goes through the binary upload route. It is zero, so every file is refused,
// when the limits cannot be read.
func mdmDeclarationAssetBytes() int {
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return 0
	}
	return int(limits.DeclarationAssetBytes) // #nosec G115 -- the limits reader keeps it below MaxInt32.
}

var (
	mdmDeclarationSaveSchema = strictObject{fields: map[string]strictRule{
		"declarationId": {kind: strictString}, "class": {kind: strictString}, "type": {kind: strictString},
		"identifier": {kind: strictString}, "payload": {kind: strictString}, "enrolmentIds": {kind: strictStringArray},
		"displayName": {kind: strictString},
		"asset": {kind: strictObjectKind, object: strictObject{fields: map[string]strictRule{
			"contentType": {kind: strictString}, "contentBase64": {kind: strictString},
		}, required: required("contentType", "contentBase64")}},
	}, required: required("class", "type", "identifier", "payload", "enrolmentIds")}
	mdmDeclarationAssignmentSchema = strictObject{fields: map[string]strictRule{
		"declarationId": {kind: strictString}, "enrolmentId": {kind: strictString},
	}, required: required("declarationId", "enrolmentId")}
	mdmDeclarationRenameSchema = strictObject{fields: map[string]strictRule{
		"displayName": {kind: strictString},
	}, required: required("displayName")}
	mdmDeclarationEnableSchema = strictObject{fields: map[string]strictRule{
		"acknowledgeIrreversible": {kind: strictBoolean},
	}, required: required("acknowledgeIrreversible")}
	mdmDeclarativeSyncSchema = strictObject{fields: map[string]strictRule{}, required: required()}
)

func decodeMDMDeclarationPayload(encoded string) ([]byte, bool) {
	if encoded == "" || strings.ContainsAny(encoded, "\r\n") {
		return nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(decoded) == 0 || len(decoded) > mdmDeclarationPayloadBytes || base64.StdEncoding.EncodeToString(decoded) != encoded {
		return nil, false
	}
	if !validMDMDeclarationPayloadJSON(decoded) {
		return nil, false
	}
	return append([]byte(nil), decoded...), true
}

func decodeMDMDeclarationAsset(raw json.RawMessage) (string, []byte, bool) {
	fields, err := decodeStrictObject(raw, mdmDeclarationSaveSchema.fields["asset"].object)
	if err != nil {
		return "", nil, false
	}
	contentType, typeOK := decodeJSONString(fields["contentType"])
	encoded, contentOK := decodeJSONString(fields["contentBase64"])
	if !typeOK || !validMDMDeclarationAssetContentType(contentType) || !contentOK || encoded == "" || strings.ContainsAny(encoded, "\r\n") {
		return "", nil, false
	}
	content, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(content) == 0 || len(content) > mdmDeclarationAssetBytes() || base64.StdEncoding.EncodeToString(content) != encoded {
		return "", nil, false
	}
	return contentType, content, true
}

func validMDMDeclarationAssetContentType(value string) bool {
	if len(value) == 0 || len(value) > 255 || !utf8.ValidString(value) || strings.ContainsAny(value, "\r\n") {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(value)
	if err != nil || strings.Count(mediaType, "/") != 1 {
		return false
	}
	for _, character := range value {
		if character <= 0x1f || character == 0x7f {
			return false
		}
	}
	return true
}

func validMDMDeclarationPayloadJSON(raw []byte) bool {
	if !utf8.Valid(raw) || validateRawJSONEncoding(raw) != nil {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decodeMDMDeclarationPayloadValue(decoder, 1, true); err != nil {
		return false
	}
	_, err := decoder.Token()
	return errors.Is(err, io.EOF)
}

func decodeMDMDeclarationPayloadValue(decoder *json.Decoder, depth uint64, root bool) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	if delimiter, ok := token.(json.Delim); ok {
		if depth > 32 {
			return errors.New("declaration payload nesting is too deep")
		}
		switch delimiter {
		case '{':
			seen := map[string]struct{}{}
			for decoder.More() {
				key, err := decoder.Token()
				if err != nil {
					return err
				}
				name, ok := key.(string)
				if !ok {
					return errors.New("declaration payload object key is invalid")
				}
				if _, exists := seen[name]; exists {
					return errors.New("declaration payload contains a duplicate key")
				}
				seen[name] = struct{}{}
				if err := decodeMDMDeclarationPayloadValue(decoder, depth+1, false); err != nil {
					return err
				}
			}
			closing, err := decoder.Token()
			if err != nil {
				return err
			}
			if closing != json.Delim('}') {
				return errors.New("declaration payload object is not closed")
			}
		case '[':
			if root {
				return errors.New("declaration payload must be an object")
			}
			for decoder.More() {
				if err := decodeMDMDeclarationPayloadValue(decoder, depth+1, false); err != nil {
					return err
				}
			}
			closing, err := decoder.Token()
			if err != nil {
				return err
			}
			if closing != json.Delim(']') {
				return errors.New("declaration payload array is not closed")
			}
		default:
			return errors.New("declaration payload delimiter is invalid")
		}
		return nil
	}
	if root {
		return errors.New("declaration payload must be an object")
	}
	if token == nil {
		return nil
	}
	if value, ok := token.(string); ok && !utf8.ValidString(value) {
		return errors.New("declaration payload string is not UTF-8")
	}
	return nil
}

func validMDMDeclarationClass(value string) bool {
	switch value {
	case "activation", "asset", "configuration", "management":
		return true
	default:
		return false
	}
}

func validMDMDeclarationType(value string) bool {
	return utf8.ValidString(value) && len(value) > 0 && len(value) <= 255
}

func validMDMDeclarationIdentifier(value string) bool {
	if !utf8.ValidString(value) || len(value) == 0 || len(value) > 255 || strings.ContainsRune(value, '/') {
		return false
	}
	for _, character := range value {
		if character <= 0x1f || character == 0x7f {
			return false
		}
	}
	return true
}
