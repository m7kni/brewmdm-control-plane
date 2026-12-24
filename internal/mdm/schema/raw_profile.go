package schema

import (
	"errors"
	"fmt"
	"strings"
	"sync"
)

// RawKeyError attributes a refusal to one raw profile payload or wire key, so
// a caller can name exactly what was refused. Key is empty when the whole
// payload type was refused. It wraps the generated refusal, which keeps its
// typed supervision and User Enrollment causes matchable with errors.Is.
//
// A refusal that matches ErrUnavailableOnPlatform, ErrRemovedAtOS or
// ErrUnknownKey names its reason with errors.Is. Replacement is set only for an
// ErrRemovedAtOS refusal whose generated metadata names a declarative successor.
type RawKeyError struct {
	Payload     string
	Key         string
	Err         error
	Replacement *BuilderReplacement
}

// Error is the generated refusal unchanged: callers that already prefix the key
// (the enrolment payload validator) keep their wording. Read Payload and Key to
// name what was refused.
func (e *RawKeyError) Error() string { return e.Err.Error() }

func (e *RawKeyError) Unwrap() error { return e.Err }

// ValidateRawProfileKeys maps the keys present in one raw profile payload to
// generated paths and delegates every match to ValidateKey. Array item names
// are generator names, so they are matched as structural segments rather than
// invented from the uploaded plist.
func ValidateRawProfileKeys(name string, paths [][]string, target Target) error {
	if err := Validate(FamilyProfile, name, target); err != nil {
		return rawKeyError(name, "", "", "", err)
	}
	for _, path := range paths {
		if err := rawFreeFormUserEnrollmentRefusal(name, path, target); err != nil {
			return &RawKeyError{Payload: name, Key: path[0], Err: err}
		}
		matchPath := path
		if name == HomeScreenLayoutPayloadType {
			matchPath = homeScreenIconPath(path)
		}
		matched := false
		for _, item := range Items {
			if item.Family != FamilyProfile || item.Name != name || item.Path == "" {
				continue
			}
			if !rawItemMatches(name, item, matchPath) {
				continue
			}
			matched = true
			if err := ValidateKey(FamilyProfile, name, item.Path, target); err != nil {
				return rawKeyError(name, strings.Join(path, "."), item.Schema, item.Path, err)
			}
		}
		if !matched {
			key := strings.Join(path, ".")
			return &RawKeyError{Payload: name, Key: key, Err: refusal(ErrUnknownKey, "raw profile key %q is unknown for %s", key, name)}
		}
	}
	return nil
}

// HomeScreenLayoutPayloadType names Apple's recursive Home Screen payload.
const HomeScreenLayoutPayloadType = "com.apple.homescreenlayout"

// The pinned Home Screen schema uses the same IconItem definition for Dock,
// Pages, and recursive folder Pages. The generator stops at ancestor YAML
// aliases, so a nested icon's leaf uses the first IconItem under that root.
// ValidateRawProfileKeys retains the original path for refusals.
func homeScreenIconPath(path []string) []string {
	for _, key := range path {
		if strings.Contains(key, ".") {
			return nil // Home Screen keys are literal and never contain dots.
		}
	}
	if len(path) < 3 || (path[0] != "Dock" && path[0] != "Pages") {
		return path
	}
	for _, key := range path[1 : len(path)-1] {
		if key != "Pages" {
			return path
		}
	}
	return []string{path[0], path[len(path)-1]}
}

// rawKeyError attributes a generated refusal to the payload or key it judged and,
// for a removed item, to the replacement the pinned builder metadata names.
// schema and itemPath identify the generated key item (both empty for a whole
// payload).
func rawKeyError(payload, key, schema, itemPath string, err error) *RawKeyError {
	refused := &RawKeyError{Payload: payload, Key: key, Err: err}
	if errors.Is(err, ErrRemovedAtOS) {
		refused.Replacement = rawReplacement(payload, schema, itemPath)
	}
	return refused
}

// rawReplacement reads the declarative successor of a profile key, or of a whole
// payload type when itemPath is empty, from the generated builder catalogue. It
// is nil when Apple's schema names none. Several schema files can share one wire
// payload type, so a payload-level successor is returned only when every such
// schema names the same one.
func rawReplacement(payload, schema, itemPath string) *BuilderReplacement {
	if itemPath != "" {
		descriptor, ok, err := LookupBuilderDescriptor(string(FamilyProfile), schema)
		if err != nil || !ok {
			return nil
		}
		for _, field := range descriptor.Type.Fields {
			if field.Path == itemPath {
				return field.Replacement
			}
		}
		return nil
	}
	catalogue, err := LoadBuilderCatalogue()
	if err != nil {
		return nil
	}
	var found *BuilderReplacement
	for _, summary := range catalogue.Types {
		if summary.Family != string(FamilyProfile) || summary.PayloadType != payload {
			continue
		}
		if summary.Replacement == nil || found != nil && *found != *summary.Replacement {
			return nil
		}
		copied := *summary.Replacement
		found = &copied
	}
	return found
}

// UserEnrollmentRefusal reports the first generated User Enrollment refusal for
// one command, profile payload or declaration and the raw wire-key paths
// present in it. It is nil for every non-User-Enrollment target and for items
// the generated tables allow. A name absent from the tables is an error
// without the User Enrollment sentinel, so it is never mistaken for Apple's
// reason. Keys that match no generated path are ignored.
func UserEnrollmentRefusal(family Family, name string, paths [][]string, target Target) error {
	if target.Enrollment != "user" {
		return nil
	}
	if err := validateTarget(target); err != nil {
		return err
	}
	known := false
	for _, item := range Items {
		if item.Family != family || item.Name != name {
			continue
		}
		if item.Path == "" {
			known = true
			if err := item.userEnrollmentRefusal(target); err != nil {
				return err
			}
			continue
		}
		for _, path := range paths {
			if !rawItemMatches(name, item, path) {
				continue
			}
			if err := item.userEnrollmentRefusal(target); err != nil {
				return fmt.Errorf("key %q: %w", strings.Join(path, "."), err)
			}
		}
	}
	if !known {
		return fmt.Errorf("%s %q is not in Apple's schema", family, name)
	}
	if family == FamilyProfile {
		for _, path := range paths {
			if err := rawFreeFormUserEnrollmentRefusal(name, path, target); err != nil {
				return err
			}
		}
	}
	return nil
}

// rawUserEnrollmentForbiddenRootKeys lists root keys of free-form (root ANY)
// payloads that Apple's prose forbids for User Enrollment while the generated
// tables, which only carry the root ANY, cannot say so. Each payload's
// mdm/profiles/<payload>.yaml (apple/device-management at the pinned
// appleRevision) has payloadkeys ANY, type <any>, content "Keys relevant to
// 802.1x configuration. User enrollment payloads do not support the various
// proxy keys including ProxyType, ProxyServer, ProxyServerPort, ProxyUsername,
// ProxyPassword, ProxyPACURL and ProxyPACFallbackAllowed."
var rawUserEnrollmentForbiddenRootKeys = func() map[string]map[string]bool {
	keys := map[string]bool{}
	for _, key := range []string{"ProxyType", "ProxyServer", "ProxyServerPort", "ProxyUsername", "ProxyPassword", "ProxyPACURL", "ProxyPACFallbackAllowed"} {
		keys[key] = true
	}
	payloads := map[string]map[string]bool{}
	for _, payload := range []string{
		"com.apple.firstethernet.managed", "com.apple.firstactiveethernet.managed",
		"com.apple.secondethernet.managed", "com.apple.secondactiveethernet.managed",
		"com.apple.thirdethernet.managed", "com.apple.thirdactiveethernet.managed",
		"com.apple.globalethernet.managed",
	} {
		payloads[payload] = keys
	}
	return payloads
}()

// rawFreeFormUserEnrollmentRefusal refuses a documented-unsupported root key of
// a free-form payload for a User Enrollment target, with the same error shape as
// the generated per-key refusal (for example the Wi-Fi proxy keys).
func rawFreeFormUserEnrollmentRefusal(name string, path []string, target Target) error {
	if target.Enrollment != "user" || len(path) == 0 || !rawUserEnrollmentForbiddenRootKeys[name][path[0]] || len(path) != 1 {
		return nil
	}
	return fmt.Errorf("%s: %w: Apple's profile definition for %s marks it unsupported for User Enrollment", path[0], ErrUserEnrollmentForbidden, name)
}

// rawItemMatches reports whether one raw wire-key path is the generated item,
// applying the structural array and wildcard markers each pinned payload uses.
func rawItemMatches(name string, item Item, path []string) bool {
	switch name {
	case GeneratedSystemExtensionsEditorDescriptor.PayloadType:
		return systemExtensionsRawPathMatches(item.Path, path)
	case GeneratedManagedLoginItemsEditorPayloadType:
		return managedLoginItemsRawPathMatches(item.Path, path)
	}
	return rawPathMatches(name, item.Path, path)
}

// Apple's system-extension dictionary keys use the canonical bare ANY marker
// and array children use generated names ending in Items. Interpret those only
// at the structural positions proved by the pinned dedicated descriptor; do
// not turn arbitrary ANY names or plural suffixes into global wildcards.
func systemExtensionsRawPathMatches(path string, raw []string) bool {
	segments := strings.Split(path, ".")
	parent := ""
	for _, segment := range segments {
		parentType := ""
		for _, field := range GeneratedSystemExtensionsEditorDescriptor.Fields {
			if field.Path == parent {
				parentType = field.ValueType
				break
			}
		}
		if parent != "" {
			parent += "."
		}
		parent += segment
		if parentType == "array" {
			// The generated array child is structural, not a wire key.
			continue
		}
		if len(raw) == 0 || (segment != raw[0] && (segment != "ANY" || parentType != "dictionary")) {
			return false
		}
		raw = raw[1:]
	}
	return len(raw) == 0
}

// Managed login items have a canonical Rule array-item marker. Normalize only
// the exact paths generated from array parents in this payload's pinned metadata.
// Literal Rule/ANY keys and unrelated suffixes remain ordinary unknown wire keys.
// The public profile validator checks these containers before flattening: paths
// alone do not prove that the uploaded value is an array of dictionary items.
func managedLoginItemsRawPathMatches(path string, raw []string) bool {
	parent := ""
	for _, segment := range strings.Split(path, ".") {
		if parent != "" {
			parent += "."
		}
		parent += segment
		if GeneratedManagedLoginItemsEditorArrayItemPaths[parent] {
			continue
		}
		if len(raw) == 0 || segment != raw[0] {
			return false
		}
		raw = raw[1:]
	}
	return len(raw) == 0
}

// rawPathMatches reports whether the raw wire-key path is the generated item
// path. The raw path is structured data: each element is one complete wire key,
// compared against the generated path string as a whole, so a wire key that
// contains dots (Energy Saver power dictionaries, Mobility keys) matches without
// re-splitting either side on a separator. Generated Item and Dict segments are
// structural array and wrapper markers and consume no raw key. Because the
// generated tables flatten paths to one dotted string, a dotted wire key and the
// same words as nested keys are indistinguishable here (as they already were for
// nested keys); a generator that emits wire-key segments would remove that.
//
// A generated ANY segment (or "ANY <description>") stands for any one wire key
// of an ANY-keyed dictionary. A key that a specific generated item pins at the
// same position is never taken by the wildcard, so the pinned item judges that
// key and everything nested under it. Keys nested under a leaf ANY are accepted
// only when the pinned Apple value type of that ANY is <any> (rawAnyValuedPaths).
func rawPathMatches(name, generated string, raw []string) bool {
	return rawPathTail(name, generated, generated, raw)
}

func rawPathTail(name, full, rest string, raw []string) bool {
	if rest == "" {
		return len(raw) == 0
	}
	segment, after, _ := strings.Cut(rest, ".")
	if isRawItemSegment(segment) || rawArrayItemPaths[name][full[:len(full)-len(rest)+len(segment)]] {
		if rawPathTail(name, full, after, raw) {
			return true
		}
		// A dotted wire key may begin with a segment that looks structural.
		if len(raw) == 0 || !strings.Contains(raw[0], ".") {
			return false
		}
	}
	if len(raw) == 0 {
		return false
	}
	key := raw[0]
	if key != "" && strings.HasPrefix(rest, key) {
		tail := rest[len(key):]
		if tail == "" {
			if len(raw) == 1 {
				return true
			}
		} else if tail[0] == '.' && rawPathTail(name, full, tail[1:], raw[1:]) {
			return true
		}
	}
	if isRawWildcardSegment(segment) && (isRawWildcardSegment(key) || !rawPinnedPrefix(name, full[:len(full)-len(rest)]+key)) {
		if after == "" {
			// Leaf ANY: one key, plus nested keys only for an "any" valued entry.
			return len(raw) == 1 || rawAnyValuedPath(name, full)
		}
		return rawPathTail(name, full, after, raw[1:])
	}
	return false
}

var (
	rawPinnedOnce     sync.Once
	rawPinnedPrefixes map[string]bool
)

// rawPinnedPrefix reports whether a generated item of the payload is at, or
// beneath, the given dotted path (for a wildcard position: the path of the key
// the wildcard would otherwise take).
func rawPinnedPrefix(name, path string) bool {
	rawPinnedOnce.Do(func() {
		rawPinnedPrefixes = map[string]bool{}
		for _, item := range Items {
			for end := 0; end <= len(item.Path); end++ {
				if end == len(item.Path) || item.Path[end] == '.' {
					rawPinnedPrefixes[item.Name+"\x00"+item.Path[:end]] = true
				}
			}
		}
	})
	return rawPinnedPrefixes[name+"\x00"+path]
}

func isRawItemSegment(segment string) bool {
	return strings.HasSuffix(segment, "Item") || strings.HasSuffix(segment, "Dict")
}

func isRawWildcardSegment(segment string) bool {
	return segment == "ANY" || strings.HasPrefix(segment, "ANY ")
}

// rawAnyValuedPaths lists the generated ANY paths whose pinned Apple value type
// is <any>, the only case where keys nested beneath an ANY are not defined by
// the schema. The generated profile tables carry no value types, so each entry
// is taken from the pinned Apple profile definition (apple/device-management at
// the pinned appleRevision, mdm/profiles/<payload>.yaml). Every other ANY
// accepts exactly one key and keeps its value shape checked elsewhere.
var rawAnyValuedPaths = map[string]map[string]bool{
	// extensiblesso.yaml: ExtensionData.ANY, type <any>, "Keys and values to pass
	// to the app extension".
	"com.apple.extensiblesso": {"ExtensionData.ANY": true},
	// <payload>.yaml: payloadkeys[ANY], type <any>, "Keys relevant to 802.1x
	// configuration". The whole payload body is the free-form key set.
	"com.apple.firstethernet.managed":        {"ANY": true},
	"com.apple.firstactiveethernet.managed":  {"ANY": true},
	"com.apple.secondethernet.managed":       {"ANY": true},
	"com.apple.secondactiveethernet.managed": {"ANY": true},
	"com.apple.thirdethernet.managed":        {"ANY": true},
	"com.apple.thirdactiveethernet.managed":  {"ANY": true},
	"com.apple.globalethernet.managed":       {"ANY": true},
	// com.apple.dnsProxy.managed.yaml: ProviderConfiguration.ANY, type <any>,
	// "Key/value pairs" of vendor-specific configuration items.
	"com.apple.dnsProxy.managed": {"ProviderConfiguration.ANY": true},
	// com.apple.webcontent-filter.yaml: VendorConfig.ANY, type <any>, "The custom
	// key/value pairs for the filtering service".
	"com.apple.webcontent-filter": {"VendorConfig.ANY": true},
	// com.apple.ManagedClient.preferences.yaml: PayloadContent.ANY.{Forced,
	// Set-Once}.Settings.mcx_preference_settings.ANY, type <any>, "The
	// setting/value pairs".
	"com.apple.ManagedClient.preferences": {
		"PayloadContent.ANY.Forced.Settings.mcx_preference_settings.ANY":   true,
		"PayloadContent.ANY.Set-Once.Settings.mcx_preference_settings.ANY": true,
	},
}

// rawArrayItemPaths lists generated paths that name an array's element rather
// than a wire key, for names the generator does not suffix with Item or Dict.
// ManagedClient.preferences.yaml: Forced and Set-Once are <array> whose element
// dictionary is described by the child key Settings.
var rawArrayItemPaths = map[string]map[string]bool{
	"com.apple.ManagedClient.preferences": {
		"PayloadContent.ANY.Forced.Settings":   true,
		"PayloadContent.ANY.Set-Once.Settings": true,
	},
}

func rawAnyValuedPath(name, path string) bool {
	return rawAnyValuedPaths[name][path]
}
