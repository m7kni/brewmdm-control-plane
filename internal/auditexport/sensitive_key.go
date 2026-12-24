package auditexport

import (
	_ "embed"
	"encoding/json"
	"strings"
	"sync"
)

// sensitiveKeyRulesJSON is the one key-name masking list. The web builder
// mirrors it (web/src/features/mdm-configuration/schema-facts.ts) and a test
// there holds the two equal; the catalogue proof lives in internal/mdm/schema.
//
//go:embed sensitive_key_rules.json
var sensitiveKeyRulesJSON []byte

type sensitiveKeyRuleSet struct {
	Fragments       []string            `json:"fragments"`
	TailWords       []string            `json:"tailWords"`
	Exact           []string            `json:"exact"`
	NonSecret       []string            `json:"nonSecret"`
	NonSecretByKind map[string][]string `json:"nonSecretByKind"`
	Paths           []sensitivePathRule `json:"paths"`
	Inline          []sensitivePathRule `json:"inlineDeclarations"`
}

// sensitivePathRule masks Key, a member of a payload object whose PayloadType
// is PayloadType, whatever the key's name: a certificate or key data field.
type sensitivePathRule struct {
	PayloadType string `json:"payloadType"`
	Key         string `json:"key"`
	Holds       string `json:"holds"`
}

var sensitiveKeyRules = func() sensitiveKeyRuleSet {
	var rules sensitiveKeyRuleSet
	if err := json.Unmarshal(sensitiveKeyRulesJSON, &rules); err != nil || len(rules.Fragments) == 0 || len(rules.Paths) == 0 || len(rules.Inline) == 0 {
		panic("auditexport: sensitive_key_rules.json is invalid")
	}
	for _, rule := range append(append([]sensitivePathRule{}, rules.Paths...), rules.Inline...) {
		if rule.PayloadType == "" || rule.Key == "" {
			panic("auditexport: sensitive_key_rules.json has an incomplete path rule")
		}
	}
	return rules
}()

func nameSet(names []string) map[string]struct{} {
	set := make(map[string]struct{}, len(names))
	for _, name := range names {
		set[name] = struct{}{}
	}
	return set
}

var (
	nonSecretKeys   = nameSet(sensitiveKeyRules.NonSecret)
	nonSecretKindOf = func() map[string]string {
		kinds := map[string]string{}
		for kind, names := range sensitiveKeyRules.NonSecretByKind {
			switch kind {
			case KindBoolean, KindNumber, KindArray, KindObject:
			default:
				panic("auditexport: sensitive_key_rules.json has an unknown nonSecretByKind kind")
			}
			for _, name := range names {
				kinds[name] = kind
			}
		}
		return kinds
	}()
	exactSecretKeys = nameSet(sensitiveKeyRules.Exact)
	tailWordKeys    = nameSet(sensitiveKeyRules.TailWords)
	sensitivePaths  = pathSet(sensitiveKeyRules.Paths)
	inlinePaths     = pathSet(sensitiveKeyRules.Inline)
)

func pathSet(rules []sensitivePathRule) map[string]map[string]struct{} {
	paths := map[string]map[string]struct{}{}
	for _, rule := range rules {
		payloadType := strings.ToLower(rule.PayloadType)
		if paths[payloadType] == nil {
			paths[payloadType] = map[string]struct{}{}
		}
		paths[payloadType][normalizeKey(rule.Key)] = struct{}{}
	}
	return paths
}

// JSON value kinds, as SensitiveMember takes them. KindUnknown is a member
// whose value is not at hand (a key on its own).
const (
	KindUnknown = ""
	KindString  = "string"
	KindBoolean = "boolean"
	KindNumber  = "number"
	KindArray   = "array"
	KindObject  = "object"
	KindNull    = "null"
)

// ValueKind is the JSON kind of a decoded value.
func ValueKind(value any) string {
	switch value.(type) {
	case nil:
		return KindNull
	case string:
		return KindString
	case bool:
		return KindBoolean
	case float64, json.Number:
		return KindNumber
	case []any:
		return KindArray
	case map[string]any:
		return KindObject
	}
	return KindUnknown
}

// PayloadTypeKey is the member that names a payload object's type. Path
// masking reads it as a type discriminator, never any other value.
const PayloadTypeKey = "PayloadType"

func normalizeKey(key string) string {
	return strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(key, "_", ""), "-", ""))
}

// SensitiveKey is the key-name masking list: a key whose normalised name
// contains one of the listed fragments, whose last camelCase or snake_case word
// (or last two words joined) is a listed short word such as PIN or PSK, or
// whose whole name is listed (Identity, the PKCS #12 identity data), never has
// its value shown. Short words count only at the end of a key, so pinIncluded
// and challengeId stay visible. It looks at the key only, never at what a value contains. The listed
// nonSecret names are booleans, enums, URLs and asset references that merely
// mention a secret word and stay visible. SensitiveKey answers for a key on
// its own, as if its value had the kind the catalogue gives it; a caller that
// holds the value uses SensitiveMember.
func SensitiveKey(key string) bool { return sensitiveKey(key) }

func sensitiveKey(key string) bool { return SensitiveMember(key, KindUnknown) }

// SensitiveMember is SensitiveKey for a member whose value has the given JSON
// kind (KindUnknown when no value is at hand). A nonSecretByKind exemption
// holds only for the kind the catalogue gives that name (a boolean for
// OneTimeUserPassword, an array for CredentialBundleIDACL), so a string, an
// array or a dictionary under a boolean name in a free-form region (app
// configuration, custom preferences) is masked. It reads the value's JSON
// kind, never its content.
func SensitiveMember(key, kind string) bool {
	if len(key) > maximumCachedKeyBytes {
		return classifyMember(key, kind)
	}
	member := keyAndKind{key, kind}
	memberVerdicts.RLock()
	sensitive, found := memberVerdicts.entries[member]
	memberVerdicts.RUnlock()
	if found {
		return sensitive
	}
	sensitive = classifyMember(key, kind)
	memberVerdicts.Lock()
	defer memberVerdicts.Unlock()
	if len(memberVerdicts.entries) >= maximumCachedMembers {
		clear(memberVerdicts.entries)
	}
	// A key can be a slice of a much larger document, so keep a copy.
	memberVerdicts.entries[keyAndKind{strings.Clone(key), strings.Clone(kind)}] = sensitive
	return sensitive
}

// An audit export classifies the same few keys once per event, so verdicts are
// kept. Keys can come from free-form documents, so both the number and the
// length of those kept are bounded; anything else is classified each time.
const (
	maximumCachedMembers  = 4096
	maximumCachedKeyBytes = 128
)

type keyAndKind struct{ key, kind string }

var memberVerdicts = struct {
	sync.RWMutex
	entries map[keyAndKind]bool
}{entries: map[keyAndKind]bool{}}

// classifyMember is the rule itself, a pure function of the key and kind.
func classifyMember(key, kind string) bool {
	normalized := normalizeKey(key)
	if _, visible := nonSecretKeys[normalized]; visible {
		return false
	}
	if exempt, listed := nonSecretKindOf[normalized]; listed && (kind == KindUnknown || kind == exempt) {
		return false
	}
	return maskedByName(key, normalized)
}

// SensitivePath reports whether key, a member of a payload object of
// payloadType, is a certificate or key data field masked by path, whatever
// its name: PayloadContent inside a PKCS #12 payload, say, but never the
// payload array of a profile. The comparison ignores case, underscores and
// hyphens, so a near-miss spelling stays masked.
func SensitivePath(payloadType, key string) bool {
	keys, found := sensitivePaths[strings.ToLower(payloadType)]
	if !found {
		return false
	}
	_, masked := keys[normalizeKey(key)]
	return masked
}

// PayloadTypeOf returns an object's own PayloadType when it is a string.
func PayloadTypeOf(object map[string]any) string {
	payloadType, _ := object[PayloadTypeKey].(string)
	return payloadType
}

// maskedByName is the rule before the nonSecret exclusions.
func maskedByName(key, normalized string) bool {
	if _, secret := exactSecretKeys[normalized]; secret {
		return true
	}
	for _, fragment := range sensitiveKeyRules.Fragments {
		if strings.Contains(normalized, fragment) {
			return true
		}
	}
	words := keyWords(key)
	if len(words) == 0 {
		return false
	}
	last := words[len(words)-1]
	if _, secret := tailWordKeys[last]; secret {
		return true
	}
	if len(words) > 1 {
		_, secret := tailWordKeys[words[len(words)-2]+last]
		return secret
	}
	return false
}

// keyWords splits a key at non-alphanumerics, lower-to-upper camelCase
// boundaries and the end of an acronym ("maxPINAge" is max, PIN, Age) and
// lower-cases each word.
func keyWords(key string) []string {
	runes := []rune(key)
	var words []string
	var current []rune
	flush := func() {
		if len(current) > 0 {
			words = append(words, strings.ToLower(string(current)))
			current = current[:0]
		}
	}
	isUpper := func(r rune) bool { return r >= 'A' && r <= 'Z' }
	isLower := func(r rune) bool { return r >= 'a' && r <= 'z' }
	isDigit := func(r rune) bool { return r >= '0' && r <= '9' }
	for index, r := range runes {
		if !isUpper(r) && !isLower(r) && !isDigit(r) {
			flush()
			continue
		}
		if index > 0 && len(current) > 0 {
			previous := runes[index-1]
			lowerThenUpper := (isLower(previous) || isDigit(previous)) && isUpper(r)
			acronymEnd := isUpper(previous) && isUpper(r) && index+1 < len(runes) && isLower(runes[index+1])
			if lowerThenUpper || acronymEnd {
				flush()
			}
		}
		current = append(current, r)
	}
	flush()
	return words
}
