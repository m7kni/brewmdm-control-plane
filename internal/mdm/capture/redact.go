package capture

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"

	"github.com/micromdm/plist"
)

// String retention is a closed contract, never a denylist or value substitution:
// only the five documented kept string keys may survive. Unknown strings,
// including array elements, are HMAC-tagged by default. All data leaves are
// tagged, even under a kept key. Known identifier/token fields with unexpected
// scalar shapes refuse capture rather than change their plist types or leak.
func redact(raw, key []byte) ([]byte, []string, error) {
	var document map[string]any
	if len(raw) == 0 || len(raw) > 1<<20 || plist.Unmarshal(raw, &document) != nil || document == nil {
		return nil, nil, errors.New("capture plist refused")
	}
	paths := map[string]bool{}
	var visit func(any, string, bool, bool) (any, error)
	visit = func(value any, path string, sensitive, keepString bool) (any, error) {
		tag := func(data []byte) []byte {
			mac := hmac.New(sha256.New, key)
			_, _ = mac.Write(data)
			return []byte("hmac-sha256:" + hex.EncodeToString(mac.Sum(nil)))
		}
		switch typed := value.(type) {
		case map[string]any:
			for name, child := range typed {
				childPath := path + "/" + escapePath(name)
				marked := sensitive || sensitiveKey(name)
				if sensitiveKey(name) {
					paths[childPath] = true
				}
				next, err := visit(child, childPath, marked, keptStringKey(name))
				if err != nil {
					return nil, err
				}
				typed[name] = next
			}
			return typed, nil
		case []any:
			for index, child := range typed {
				next, err := visit(child, path+"/[]", sensitive, false)
				if err != nil {
					return nil, err
				}
				typed[index] = next
			}
			return typed, nil
		case string:
			if keepString && !sensitive {
				return typed, nil
			}
			paths[path] = true
			return string(tag([]byte(typed))), nil
		case []byte:
			paths[path] = true
			return tag(typed), nil
		default:
			if sensitive || keepString {
				return nil, errors.New("capture sensitive scalar shape refused")
			}
			return typed, nil
		}
	}
	result, err := visit(document, "", false, false)
	if err != nil {
		return nil, nil, err
	}
	output, err := plist.Marshal(result)
	if err != nil {
		return nil, nil, errors.New("capture encoding refused")
	}
	redacted := make([]string, 0, len(paths))
	for path := range paths {
		redacted = append(redacted, path)
	}
	sort.Strings(redacted)
	return output, redacted, nil
}

// These names are the entire safe string-retention contract. Matching is exact:
// unfamiliar casing or new extension keys cannot silently widen the contract.
func keptStringKey(key string) bool {
	switch key {
	case "ProductName", "OSVersion", "BuildVersion", "Model", "MessageType":
		return true
	default:
		return false
	}
}

// This classification only refuses malformed scalar shapes and carries
// sensitivity through containers. It NEVER decides which strings are tagged:
// every noncontracted string is already tagged, including unknown future keys.
func sensitiveKey(key string) bool {
	key = strings.ToLower(key)
	switch key {
	case "udid", "provisioningudid", "serialnumber", "imei", "meid", "devicename", "enrollmentid", "pushmagic",
		"bluetoothmac", "wifimac", "ethernetmac", "easdeviceidentifier", "deviceid", "iccid", "eid", "phonenumber", "labelid",
		"userid", "usershortname", "enrollmentuserid", "guid", "shortname", "hostname", "localhostname", "itunesstoreaccounthash":
		return true
	// These are documented boolean facts, not token material. Their strings
	// would still be tagged by the default rule if an input sent strings.
	case "activationlockallowedwhilesupervised", "bootstraptokenallowed", "promptusertoallowbootstraptokenforauthentication":
		return false
	}
	return strings.Contains(key, "token") || strings.Contains(key, "certificate")
}

// JSON-pointer escaping makes provenance unambiguous even for unusual keys.
func escapePath(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}
