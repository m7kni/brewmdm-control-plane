package declarative

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

var errCredentialDocumentInvalid = fmt.Errorf("%w: credential asset data is not the Apple credential document its type requires", errDeclarationValidation)

// credentialMember describes one member of a credential document: the JSON
// shape its value must have and whether the member must be present.
type credentialMember struct {
	shape    string
	required bool
}

// scepMembers is com.apple.credential.scep at the pinned Apple revision (the
// "scep" schema of the builder catalogue). Challenge is the secret.
var scepMembers = map[string]credentialMember{
	"URL":            {"string", true},
	"Name":           {"string", false},
	"Subject":        {"subject", false},
	"Challenge":      {"string", false},
	"Keysize":        {"integer", false},
	"Key Type":       {"string", false},
	"Key Usage":      {"integer", false},
	"CAFingerprint":  {"data", false},
	"Retries":        {"integer", false},
	"RetryDelay":     {"integer", false},
	"SubjectAltName": {"altname", false},
}

// identityMembers is com.apple.credential.identity: a PKCS#12 blob and its
// password. Password is the secret.
var identityMembers = map[string]credentialMember{
	"Identity": {"data", true},
	"Password": {"string", true},
}

var altNameMembers = []string{"rfc822Name", "dNSName", "uniformResourceIdentifier", "ntPrincipalName"}

// validateCredentialDocument checks that content is exactly one JSON object
// with the members of members, in Apple's exact case, none repeated and none
// unknown, each with the shape Apple gives it, with the media type Apple lists
// for the asset Reference. Errors are fixed strings so a refusal never carries
// the data.
func validateCredentialDocument(contentType string, content []byte, declarationType string, members map[string]credentialMember) error {
	if !slices.Contains(schema.AssetContentTypes[declarationType]["Reference"], contentType) {
		return errCredentialDocumentInvalid
	}
	values, ok := strictObject(content)
	if !ok {
		return errCredentialDocumentInvalid
	}
	for name, member := range members {
		if _, present := values[name]; member.required && !present {
			return errCredentialDocumentInvalid
		}
	}
	for name, raw := range values {
		member, known := members[name]
		if !known || !credentialShapeValid(member.shape, raw) {
			return errCredentialDocumentInvalid
		}
	}
	return nil
}

// strictObject returns the members of exactly one JSON object. A token walk
// is used because encoding/json keeps the last of a repeated member and
// matches names without regard to case.
func strictObject(data []byte) (map[string]json.RawMessage, bool) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, false
	}
	values := map[string]json.RawMessage{}
	for decoder.More() {
		token, err := decoder.Token()
		name, isString := token.(string)
		if err != nil || !isString {
			return nil, false
		}
		if _, repeated := values[name]; repeated {
			return nil, false
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, false
		}
		values[name] = raw
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, false
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return values, true
}

func credentialShapeValid(shape string, raw json.RawMessage) bool {
	// An explicit null is never a value of a typed member: encoding/json would
	// decode it into a zero string, number or slice without an error.
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return false
	}
	switch shape {
	case "string":
		var value string
		return json.Unmarshal(raw, &value) == nil && raw[0] == '"'
	case "data":
		var value string
		if json.Unmarshal(raw, &value) != nil || raw[0] != '"' || value == "" {
			return false
		}
		_, err := base64.StdEncoding.DecodeString(value)
		return err == nil
	case "integer":
		var value int64
		return json.Unmarshal(raw, &value) == nil
	case "subject":
		// An array of name parts, each an array of [type, value] string pairs.
		var parts []json.RawMessage
		if json.Unmarshal(raw, &parts) != nil {
			return false
		}
		for _, part := range parts {
			var pairs []json.RawMessage
			if json.Unmarshal(part, &pairs) != nil || pairs == nil {
				return false
			}
			for _, pair := range pairs {
				var members []json.RawMessage
				if json.Unmarshal(pair, &members) != nil || len(members) != 2 {
					return false
				}
				for _, member := range members {
					if !credentialShapeValid("string", member) {
						return false
					}
				}
			}
		}
		return true
	case "altname":
		values, ok := strictObject(raw)
		if !ok {
			return false
		}
		for name, member := range values {
			if !slices.Contains(altNameMembers, name) || !credentialShapeValid("string", member) {
				return false
			}
		}
		return true
	}
	return false
}
