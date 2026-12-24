package fleetconfig

import (
	"encoding/json"
	"math"
	"regexp"
	"sort"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

var keyPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`)
var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*\.json$`)
var revisionPattern = regexp.MustCompile(`^[0-9a-f]+$`)

func validSourceRevision(s string) bool {
	return fleetBoundsErr == nil && uint64(len(s)) == fleetBounds.SourceRevisionHexBytes && revisionPattern.MatchString(s)
}

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var directories = map[string]string{
	"StaticGroup": "resources/static-groups/", "DynamicGroup": "resources/dynamic-groups/", "Brewfile": "resources/brewfiles/",
	"MDMEditorProfile": "resources/mdm-editor-profiles/", "MDMProfile": "resources/mdm-profiles/", "MDMLayerPriority": "resources/mdm-layer-priorities/",
	"ADEProfile": "resources/ade-profiles/", "AppleBusinessBinding": "resources/apple-business-bindings/",
	gitADEDefinition: "resources/ade-definitions/", gitProfileAssignment: "resources/profile-assignments/",
	gitSetting: "resources/settings/", gitPlatformDefault: "resources/platform-defaults/",
	gitPackageAssignment: "resources/package-assignments/", gitAppStoreAssignment: "resources/app-store-assignments/",
}

// ResourceKinds lists the v2 kinds in stable plan and schema order.
func ResourceKinds() []string {
	return []string{"StaticGroup", "DynamicGroup", "Brewfile", "MDMEditorProfile", "MDMProfile", "MDMLayerPriority", "ADEProfile", "AppleBusinessBinding", gitADEDefinition, gitProfileAssignment, gitSetting, gitPlatformDefault, gitPackageAssignment, gitAppStoreAssignment}
}

// ResourceDirectory reports the exact v2 directory, without the trailing slash.
func ResourceDirectory(kind string) string { return strings.TrimSuffix(directories[kind], "/") }

func mdmExportKind(kind string) bool {
	switch kind {
	case "MDMEditorProfile", "MDMProfile", "MDMLayerPriority", "ADEProfile", "AppleBusinessBinding":
		return true
	default:
		return false
	}
}

func validKey(s string) bool {
	return fleetBoundsErr == nil && uint64(len(s)) <= fleetBounds.ResourceKeyASCIIBytes && keyPattern.MatchString(s)
}
func canonicalUUID(s string) bool { return canonicalid.Valid(s) }
func ValidateScope(s Scope) (Scope, error) {
	if s.Mode == "complete" {
		if s.Kinds != nil || s.Keys != nil {
			return Scope{}, invalid()
		}
		return s, nil
	}
	if s.Mode != "partial" || len(s.Kinds)+len(s.Keys) == 0 || s.Kinds != nil && len(s.Kinds) == 0 || s.Keys != nil && len(s.Keys) == 0 {
		return Scope{}, invalid()
	}
	s.Kinds = append([]string(nil), s.Kinds...)
	s.Keys = append([]string(nil), s.Keys...)
	sort.Strings(s.Kinds)
	sort.Strings(s.Keys)
	for i, k := range s.Kinds {
		if directories[k] == "" || i > 0 && s.Kinds[i-1] == k {
			return Scope{}, invalid()
		}
	}
	for i, k := range s.Keys {
		if !validKey(k) || i > 0 && s.Keys[i-1] == k {
			return Scope{}, invalid()
		}
	}
	return s, nil
}
func selected(s Scope, kind, key string) bool {
	if s.Mode == "complete" {
		return true
	}
	for _, k := range s.Kinds {
		if k == kind {
			return true
		}
	}
	for _, k := range s.Keys {
		if k == key {
			return true
		}
	}
	return false
}
func DerivePath(kind, name, key string) (string, error) {
	dir := directories[kind]
	if dir == "" || !validKey(key) {
		return "", invalid()
	}
	if !boundsAvailable() {
		return "", failure("unavailable")
	}
	var e error
	if kind == "MDMEditorProfile" || kind == "MDMProfile" {
		name, e = editorProfileName(name)
	} else {
		name, e = text(name, int(displayBounds.DeviceGroupNameUTF8Bytes)) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	}
	if e != nil || name == "" {
		return "", invalid()
	}
	var b strings.Builder
	dash := false
	for _, r := range name {
		if r >= 'A' && r <= 'Z' {
			r += 32
		}
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(r)
		} else {
			dash = true
		}
	}
	prefix := b.String()
	if prefix == "" {
		prefix = "resource"
	}
	suffix := "--" + key + ".json"
	if uint64(len(prefix)+len(suffix)) > fleetBounds.FilenameSlugASCIIBytes {
		prefix = strings.TrimRight(prefix[:int(fleetBounds.FilenameSlugASCIIBytes)-len(suffix)], "-") // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	}
	return dir + prefix + suffix, nil
}
func validPath(path, kind string) bool {
	dir := directories[kind]
	if dir == "" || !strings.HasPrefix(path, dir) {
		return false
	}
	slug := strings.TrimPrefix(path, dir)
	return fleetBoundsErr == nil && uint64(len(slug)) <= fleetBounds.FilenameSlugASCIIBytes && slugPattern.MatchString(slug) && !strings.Contains(slug, "/")
}

type staticSpec struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Members     []string `json:"members"`
}
type dynamicSpec struct {
	Name        string      `json:"name"`
	Description string      `json:"description,omitempty"`
	Rule        groups.Rule `json:"rule"`
}
type targetSpec struct {
	Kind     string `json:"kind"`
	Key      string `json:"key"`
	Revision uint64 `json:"revision"`
	Priority int32  `json:"priority"`
}
type brewEntry struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}
type brewSpec struct {
	Name          string      `json:"name"`
	Entries       []brewEntry `json:"entries"`
	Authoritative bool        `json:"authoritative"`
	Target        *targetSpec `json:"target,omitempty"`
}

func display(name, description string) error {
	if displayBoundsErr != nil {
		return failure("unavailable")
	}
	n, e := text(name, int(displayBounds.DeviceGroupNameUTF8Bytes)) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	if e != nil || n == "" {
		return invalid()
	}
	_, e = text(description, int(displayBounds.DeviceGroupDescriptionUTF8Bytes)) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	return e
}
func CanonicalizeResource(r Resource, limits Limits) (Resource, []byte, error) {
	if !boundsAvailable() {
		return Resource{}, nil, failure("unavailable")
	}
	if r.APIVersion != APIVersion || directories[r.Kind] == "" || !validKey(r.Key) {
		return Resource{}, nil, invalid()
	}
	if r.DesiredState == "absent" {
		if mdmExportKind(r.Kind) || r.Kind == gitProfileAssignment || r.Kind == gitADEDefinition || r.Kind == gitSetting || r.Kind == gitPlatformDefault || len(r.Spec) != 0 {
			return Resource{}, nil, invalid()
		}
		b, e := CanonicalJSON(r)
		return r, b, e
	}
	if r.DesiredState != "present" || len(r.Spec) == 0 {
		return Resource{}, nil, invalid()
	}
	shape := jsonGeneral
	switch r.Kind {
	case "MDMEditorProfile", gitProfileAssignment, gitADEDefinition:
		shape = jsonEditorSpec
	case "MDMProfile":
		shape = jsonUploadedProfileSpec
	}
	v, e := parseJSONWithShape(r.Spec, shape)
	if e != nil {
		return Resource{}, nil, e
	}
	var spec any
	switch r.Kind {
	case "StaticGroup":
		if fields, ok := v.(map[string]any); ok && fields["serialNumbers"] != nil {
			if spec, e = canonicalSerialGroup(v, limits); e != nil {
				return Resource{}, nil, e
			}
			break
		}
		m, e := object(v, []string{"name", "members"}, "description")
		if e != nil {
			return Resource{}, nil, e
		}
		if _, ok := m["members"].([]any); !ok {
			return Resource{}, nil, invalid()
		}
		var s staticSpec
		if decodeValue(v, &s) != nil || display(s.Name, s.Description) != nil || limits.MaximumTargets < 0 || len(s.Members) > limits.MaximumTargets {
			return Resource{}, nil, invalid()
		}
		sort.Strings(s.Members)
		for i, k := range s.Members {
			if !canonicalUUID(k) || i > 0 && s.Members[i-1] == k {
				return Resource{}, nil, invalid()
			}
		}
		spec = s
	case "DynamicGroup":
		m, e := object(v, []string{"name", "rule"}, "description")
		if e != nil {
			return Resource{}, nil, e
		}
		if e = strictRule(m["rule"]); e != nil {
			return Resource{}, nil, e
		}
		var s dynamicSpec
		if decodeValue(v, &s) != nil || display(s.Name, s.Description) != nil {
			return Resource{}, nil, invalid()
		}
		s.Rule, e = groups.CanonicalizeRule(s.Rule)
		if e != nil {
			return Resource{}, nil, invalid()
		}
		spec = s
	case "Brewfile":
		m, e := object(v, []string{"name", "entries", "authoritative"}, "target")
		if e != nil {
			return Resource{}, nil, e
		}
		a, ok := m["entries"].([]any)
		if !ok || uint64(len(a)) > fleetBounds.BrewfileEntries {
			return Resource{}, nil, invalid()
		}
		for _, entry := range a {
			if _, e = object(entry, []string{"kind", "value"}); e != nil {
				return Resource{}, nil, e
			}
		}
		if t, ok := m["target"]; ok {
			if _, e = object(t, []string{"kind", "key", "revision", "priority"}); e != nil {
				return Resource{}, nil, e
			}
		}
		var s brewSpec
		if decodeValue(v, &s) != nil || display(s.Name, "") != nil {
			return Resource{}, nil, invalid()
		}
		if s.Target != nil {
			t := s.Target
			if t.Kind != "StaticGroup" && t.Kind != "DynamicGroup" || !validKey(t.Key) || t.Revision == 0 || t.Revision > math.MaxInt64 {
				return Resource{}, nil, invalid()
			}
		}
		entries := make([]brewfile.StructuredEntry, 0, len(s.Entries))
		for _, entry := range s.Entries {
			entries = append(entries, brewfile.StructuredEntry{Kind: brewfile.Kind(entry.Kind), Value: entry.Value})
		}
		doc, e := brewfile.CanonicalizeStructured(entries, s.Authoritative)
		if e != nil {
			return Resource{}, nil, invalid()
		}
		s.Entries = make([]brewEntry, 0, len(doc.Entries))
		for _, entry := range doc.Entries {
			s.Entries = append(s.Entries, brewEntry{Kind: string(entry.Kind), Value: entry.Value})
		}
		spec = s
	case gitProfileAssignment:
		spec, e = canonicalGitAssignment(v)
		if e != nil {
			return Resource{}, nil, e
		}
	case gitPackageAssignment:
		spec, e = canonicalPackageAssignment(v)
		if e != nil {
			return Resource{}, nil, e
		}
	case gitAppStoreAssignment:
		spec, e = canonicalAppStoreAssignment(v)
		if e != nil {
			return Resource{}, nil, e
		}
	case gitADEDefinition:
		spec, e = canonicalGitADE(v)
		if e != nil {
			return Resource{}, nil, e
		}
	case gitSetting:
		spec, e = canonicalGitSetting(v)
		if e != nil {
			return Resource{}, nil, e
		}
	case gitPlatformDefault:
		spec, e = canonicalGitDefault(v)
		if e != nil {
			return Resource{}, nil, e
		}
	default:
		spec, e = canonicalMDMExportSpec(r.Kind, r.Key, v)
		if e != nil {
			return Resource{}, nil, e
		}
	}
	r.Spec, e = CanonicalJSON(spec)
	if e != nil {
		return Resource{}, nil, e
	}
	b, e := CanonicalJSON(r)
	return r, b, e
}
func strictRule(v any) error {
	m, e := object(v, nil, "all", "any", "not", "predicate")
	if e != nil || len(m) != 1 {
		return invalid()
	}
	for k, v := range m {
		switch k {
		case "all", "any":
			a, ok := v.([]any)
			if !ok || len(a) == 0 {
				return invalid()
			}
			for _, c := range a {
				if strictRule(c) != nil {
					return invalid()
				}
			}
		case "not":
			return strictRule(v)
		case "predicate":
			p, e := object(v, []string{"fact", "op", "value"}, "package")
			if e != nil {
				return e
			}
			if _, present := p["package"]; present && (p["fact"] != "installed_package" || p["op"] != "version_equals" && p["op"] != "version_not_equals") {
				return invalid()
			}
			for _, x := range p {
				if _, ok := x.(string); !ok {
					return invalid()
				}
			}
		}
	}
	return nil
}
func resourceFromBytes(raw []byte) (Resource, error) {
	v, e := parseJSONWithShape(raw, jsonResource)
	if e != nil {
		return Resource{}, e
	}
	m, e := object(v, []string{"apiVersion", "kind", "key", "desiredState"}, "spec")
	if e != nil {
		return Resource{}, e
	}
	state, ok := m["desiredState"].(string)
	if !ok {
		return Resource{}, invalid()
	}
	_, has := m["spec"]
	if state == "present" && !has || state == "absent" && has {
		return Resource{}, invalid()
	}
	var r Resource
	if decodeValue(v, &r) != nil {
		return Resource{}, invalid()
	}
	return r, nil
}

// decodeSpec is internal and only reads already-validated canonical resources.
func decodeSpec(r Resource, out any) error {
	if json.Unmarshal(r.Spec, out) != nil {
		return failure("unavailable")
	}
	return nil
}
