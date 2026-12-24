package layering

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"sort"
	"strings"
)

// Setting identifies a semantic entry independently of its array position or
// authoring format. A versioned adapter maps schema-backed payload fields to it.
type Setting struct {
	Kind            string
	Service         string
	IdentifierType  string
	Identifier      string
	CodeRequirement string
	Name            string
	OpaquePayload   []byte
	AuthoringKind   string
}

// CanonicalKey maps semantically equivalent profile and native fields to one
// key. Unknown settings must use an opaque whole-payload identity.
func CanonicalKey(setting Setting) (string, error) {
	switch setting.Kind {
	case "restriction":
		if setting.Name == "" {
			return "", errors.New("restriction name is required")
		}
		return "restrictions/" + url.PathEscape(setting.Name), nil
	case "pppc":
		if setting.Service == "" || setting.IdentifierType == "" || setting.Identifier == "" || setting.CodeRequirement == "" {
			return "", errors.New("PPPC identity is incomplete")
		}
		digest := sha256.Sum256([]byte(setting.CodeRequirement))
		return "pppc/" + url.PathEscape(setting.Service) + "/" + url.PathEscape(setting.IdentifierType) + "/" + url.PathEscape(setting.Identifier) + "/" + hex.EncodeToString(digest[:]), nil
	case "opaque":
		if setting.Name == "" || len(setting.OpaquePayload) == 0 {
			return "", errors.New("opaque identity is incomplete")
		}
		if strings.HasPrefix(setting.Name, "app.brewmdm.") || strings.HasPrefix(setting.Name, "com.brewmdm.layer.") || setting.AuthoringKind == "profile" && ThirdPartyPatcherIdentifier(setting.Name) {
			return "", errors.New("reserved opaque profile identity")
		}
		if setting.AuthoringKind != "profile" && setting.AuthoringKind != "native-declaration" {
			return "", errors.New("opaque authoring kind is invalid")
		}
		kind := "profile"
		if setting.AuthoringKind == "native-declaration" {
			kind = "declaration"
		}
		return "opaque/" + kind + "/" + url.PathEscape(setting.Name), nil
	default:
		return "", errors.New("unknown semantic setting")
	}
}

// Claim is one versioned adapter output, with a canonical value for a present
// setting. Absent claims are tombstones and carry no value.
type Claim struct {
	Key     string          `json:"key"`
	Desired string          `json:"desired"`
	Value   json.RawMessage `json:"value,omitempty"`
}

type Adapter func([]byte) ([]Claim, error)
type registration struct {
	adapter    Adapter
	namespaces []string
	authoring  string
}
type Registry struct {
	Version  string
	adapters map[string]registration
	sealed   bool
}

func NewRegistry(version string) (*Registry, error) {
	if strings.TrimSpace(version) == "" {
		return nil, errors.New("adapter version is required")
	}
	return &Registry{Version: version, adapters: map[string]registration{}}, nil
}
func (r *Registry) Register(authoringKind, payloadType string, adapter Adapter, namespaces ...string) error {
	if r == nil || r.sealed || adapter == nil || payloadType == "" || len(namespaces) == 0 || (authoringKind != "profile" && authoringKind != "native-declaration") {
		return errors.New("invalid adapter")
	}
	for _, namespace := range namespaces {
		if namespace == "" || !strings.HasSuffix(namespace, "/") {
			return errors.New("invalid adapter namespace")
		}
	}
	key := authoringKind + "\x00" + payloadType
	if _, exists := r.adapters[key]; exists {
		return errors.New("duplicate adapter")
	}
	r.adapters[key] = registration{adapter: adapter, namespaces: append([]string(nil), namespaces...), authoring: authoringKind}
	return nil
}
func (r *Registry) Seal(allowCrossAuthoring bool) error {
	if r == nil || len(r.adapters) == 0 {
		return errors.New("adapter registry is empty")
	}
	type ownedNamespace struct {
		prefix, authoring string
	}
	var owned []ownedNamespace
	for _, entry := range r.adapters {
		for _, namespace := range entry.namespaces {
			for _, prior := range owned {
				if prior.authoring != entry.authoring && !allowCrossAuthoring && (strings.HasPrefix(namespace, prior.prefix) || strings.HasPrefix(prior.prefix, namespace)) {
					return errors.New("namespace is shared across authoring kinds")
				}
			}
			owned = append(owned, ownedNamespace{namespace, entry.authoring})
		}
	}
	r.sealed = true
	return nil
}
func (r *Registry) Claims(authoringKind, payloadType string, payload []byte) ([]Claim, error) {
	if r == nil || !r.sealed {
		return nil, errors.New("adapter registry is not sealed")
	}
	entry, exists := r.adapters[authoringKind+"\x00"+payloadType]
	if !exists {
		return nil, errors.New("unknown adapter")
	}
	claims, err := entry.adapter(payload)
	if err != nil {
		return nil, err
	}
	if len(claims) == 0 {
		return nil, errors.New("adapter emitted no settings")
	}
	seen := map[string]bool{}
	for i := range claims {
		claim := &claims[i]
		if claim.Key == "" || seen[claim.Key] {
			return nil, errors.New("duplicate or empty canonical key")
		}
		if reservedCanonicalKey(claim.Key) {
			return nil, errors.New("reserved canonical key")
		}
		allowed := false
		for _, namespace := range entry.namespaces {
			allowed = allowed || strings.HasPrefix(claim.Key, namespace)
		}
		if !allowed {
			return nil, errors.New("canonical key outside adapter namespace")
		}
		if claim.Desired == "present" {
			claim.Value, err = canonicalJSON(claim.Value)
			if err != nil {
				return nil, err
			}
		} else if claim.Desired != "absent" || len(claim.Value) != 0 {
			return nil, errors.New("invalid desired claim")
		}
		seen[claim.Key] = true
	}
	sort.Slice(claims, func(i, j int) bool { return claims[i].Key < claims[j].Key })
	return claims, nil
}

// ThirdPartyPatcherIdentifierPrefix identifies profiles and payloads reserved
// for the Third-Party-Patcher producer.
const ThirdPartyPatcherIdentifierPrefix = "com.brewmdm.third-party-patcher."

// ThirdPartyPatcherIdentifier reports whether an identifier belongs to the
// patcher. Another profile must not claim it, and a layer must not claim it
// absent. A declaration cannot collide with a profile identifier.
func ThirdPartyPatcherIdentifier(identifier string) bool {
	return strings.HasPrefix(identifier, ThirdPartyPatcherIdentifierPrefix)
}

// AgentTrustIdentifier reports whether an identifier belongs to the profile that
// tells the agent which policy key to accept (internal/mdm/agentrollout), in any
// letter case. No other producer may claim it, remove it or claim it absent.
func AgentTrustIdentifier(identifier string) bool {
	const trust = "app.brewmdm.agent-trust"
	lower := strings.ToLower(identifier)
	return lower == trust || strings.HasPrefix(lower, trust+".")
}

func reservedCanonicalKey(key string) bool {
	if suffix, ok := strings.CutPrefix(key, "opaque/profile/"); ok && (ThirdPartyPatcherIdentifier(suffix) || AgentTrustIdentifier(suffix)) {
		return true
	}
	for _, namespace := range []string{"opaque/profile/", "opaque/declaration/"} {
		if suffix, ok := strings.CutPrefix(key, namespace); ok {
			return strings.HasPrefix(suffix, "app.brewmdm.") || strings.HasPrefix(suffix, "com.brewmdm.layer.")
		}
	}
	return false
}
