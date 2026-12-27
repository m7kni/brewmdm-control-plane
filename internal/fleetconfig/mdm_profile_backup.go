package fleetconfig

import (
	"bytes"
	"encoding/base64"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

// MaskedProfileValue replaces the value of every masked member in an exported
// profile. It is a marker, never a credential, and a profile that carries one
// is refused at restore.
const MaskedProfileValue = "brewmdm-masked-value"

// ErrMaskedProfileBackup refuses to restore an exported profile whose masked
// values must be entered again before it can be uploaded.
var ErrMaskedProfileBackup = errors.New("profile backup has masked values")

// uploadedProfileFallbackName names an exported profile whose saved display
// name cannot be a fleet resource name. The profile bytes keep the original.
const uploadedProfileFallbackName = "Uploaded profile"

type uploadedProfileSpec struct {
	Name         string             `json:"name"`
	Mobileconfig string             `json:"mobileconfig"`
	MaskedPaths  []string           `json:"maskedPaths,omitempty"`
	EnrolmentIDs []string           `json:"enrolmentIds,omitempty"`
	Groups       []groupRef         `json:"groups,omitempty"`
	AllDevices   []standingAudience `json:"allDevices,omitempty"`
}

// standingAudience is one current all-devices assignment of the profile: an
// optional platform and the groups it excludes. Like the other targets it is a
// reference for review, never applied at restore.
type standingAudience struct {
	Platform      string     `json:"platform,omitempty"`
	ExcludeGroups []groupRef `json:"excludeGroups,omitempty"`
}

// canonicalGroupRefs sorts group references by kind and key and refuses an
// invalid or repeated one.
func canonicalGroupRefs(groups []groupRef) ([]groupRef, bool) {
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].Kind != groups[j].Kind {
			return groups[i].Kind < groups[j].Kind
		}
		return groups[i].Key < groups[j].Key
	})
	for i, group := range groups {
		if !group.valid() || i > 0 && groups[i-1] == group {
			return nil, false
		}
	}
	return groups, true
}

func uploadedProfileName(name string) string {
	if _, err := editorProfileName(name); err != nil {
		return uploadedProfileFallbackName
	}
	return name
}

// maskProfile masks every member the shared masking list names: by key name
// with the value's kind, by payload type and key for certificate and key data,
// and whole inline declaration members. It never reads a value to decide. A
// profile with nothing to mask is returned byte for byte.
func maskProfile(raw []byte) ([]byte, []string, error) {
	if len(raw) == 0 || profiles.HasAttachedCMSSignature(raw) {
		return nil, nil, invalid()
	}
	var document map[string]any
	if plist.Unmarshal(raw, &document) != nil || document == nil {
		return nil, nil, invalid()
	}
	var paths []string
	var visit func(value any, path string)
	visit = func(value any, path string) {
		switch typed := value.(type) {
		case map[string]any:
			payloadType := auditexport.PayloadTypeOf(typed)
			for key, child := range typed {
				childPath := path + "/" + profilePointerToken(key)
				masked := auditexport.SensitiveMember(key, plistValueKind(child))
				if payloadType != "" && (auditexport.SensitivePath(payloadType, key) || auditexport.SensitiveInline(payloadType, key)) {
					masked = true
				}
				if masked {
					typed[key] = MaskedProfileValue
					paths = append(paths, childPath)
					continue
				}
				visit(child, childPath)
			}
		case []any:
			for index, child := range typed {
				visit(child, path+"/"+strconv.Itoa(index))
			}
		}
	}
	visit(document, "")
	if len(paths) == 0 {
		return raw, nil, nil
	}
	sort.Strings(paths)
	masked, err := plist.MarshalIndent(document, "\t")
	if err != nil {
		return nil, nil, invalid()
	}
	return masked, paths, nil
}

// plistValueKind maps a decoded plist value to the JSON kind the masking list
// takes. Data and dates are text-like values, as their base64 or ISO forms are.
func plistValueKind(value any) string {
	switch value.(type) {
	case string, []byte, time.Time:
		return auditexport.KindString
	case bool:
		return auditexport.KindBoolean
	case int64, uint64, float32, float64, plist.UID:
		return auditexport.KindNumber
	case []any:
		return auditexport.KindArray
	case map[string]any:
		return auditexport.KindObject
	default:
		return auditexport.KindUnknown
	}
}

// profilePointerToken is JSON Pointer escaping, so a key containing a slash
// cannot be confused with a deeper path.
func profilePointerToken(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}

// byAudience sorts standing audiences by their canonical JSON.
type byAudience struct {
	items []standingAudience
	order []string
}

func (b byAudience) Len() int           { return len(b.items) }
func (b byAudience) Less(i, j int) bool { return b.order[i] < b.order[j] }
func (b byAudience) Swap(i, j int) {
	b.items[i], b.items[j] = b.items[j], b.items[i]
	b.order[i], b.order[j] = b.order[j], b.order[i]
}

func canonicalUploadedProfileSpec(v any) (uploadedProfileSpec, error) {
	var s uploadedProfileSpec
	if _, err := object(v, []string{"name", "mobileconfig"}, "maskedPaths", "enrolmentIds", "groups", "allDevices"); err != nil || decodeValue(v, &s) != nil {
		return uploadedProfileSpec{}, invalid()
	}
	if _, err := editorProfileName(s.Name); err != nil {
		return uploadedProfileSpec{}, invalid()
	}
	content, err := base64.StdEncoding.DecodeString(s.Mobileconfig)
	if err != nil || len(content) == 0 || base64.StdEncoding.EncodeToString(content) != s.Mobileconfig || profiles.HasAttachedCMSSignature(content) {
		return uploadedProfileSpec{}, invalid()
	}
	var document map[string]any
	if plist.Unmarshal(content, &document) != nil || document == nil {
		return uploadedProfileSpec{}, invalid()
	}
	sort.Strings(s.MaskedPaths)
	for i, path := range s.MaskedPaths {
		if !strings.HasPrefix(path, "/") || i > 0 && s.MaskedPaths[i-1] == path {
			return uploadedProfileSpec{}, invalid()
		}
	}
	// Only a profile that lists its masked paths may carry the marker, so a
	// restore never uploads the marker as if it were the original value.
	if len(s.MaskedPaths) == 0 && bytes.Contains(content, []byte(MaskedProfileValue)) {
		return uploadedProfileSpec{}, invalid()
	}
	sort.Strings(s.EnrolmentIDs)
	for i, id := range s.EnrolmentIDs {
		if !canonicalid.Valid(id) || i > 0 && s.EnrolmentIDs[i-1] == id {
			return uploadedProfileSpec{}, invalid()
		}
	}
	var ok bool
	if s.Groups, ok = canonicalGroupRefs(s.Groups); !ok {
		return uploadedProfileSpec{}, invalid()
	}
	audiences := make([]string, len(s.AllDevices))
	for i := range s.AllDevices {
		audience := &s.AllDevices[i]
		if audience.Platform != "" && audience.Platform != "macos" && audience.Platform != "ios" {
			return uploadedProfileSpec{}, invalid()
		}
		if audience.ExcludeGroups, ok = canonicalGroupRefs(audience.ExcludeGroups); !ok {
			return uploadedProfileSpec{}, invalid()
		}
		order, err := CanonicalJSON(*audience)
		if err != nil {
			return uploadedProfileSpec{}, invalid()
		}
		audiences[i] = string(order)
	}
	sort.Sort(byAudience{s.AllDevices, audiences})
	for i := 1; i < len(audiences); i++ {
		if audiences[i-1] == audiences[i] {
			return uploadedProfileSpec{}, invalid()
		}
	}
	return s, nil
}

// DecodeUploadedProfileBackup validates one fleet-v2 MDMProfile resource and
// returns its exact profile bytes for an ordinary upload. The caller chooses
// the destination enrolment: the source enrolments and groups are references
// for review, never targets. A profile with masked values is refused with
// ErrMaskedProfileBackup, because its secrets must be entered again.
func DecodeUploadedProfileBackup(raw []byte) ([]byte, error) {
	if !boundsAvailable() || uint64(len(raw)) > fleetBounds.ResourceBytes {
		return nil, invalid()
	}
	resource, err := resourceFromBytes(raw)
	if err != nil || resource.APIVersion != APIVersion || resource.Kind != "MDMProfile" || resource.DesiredState != "present" || !validKey(resource.Key) {
		return nil, invalid()
	}
	v, err := parseJSONWithShape(resource.Spec, jsonUploadedProfileSpec)
	if err != nil {
		return nil, err
	}
	spec, err := canonicalUploadedProfileSpec(v)
	if err != nil {
		return nil, err
	}
	if len(spec.MaskedPaths) != 0 {
		return nil, ErrMaskedProfileBackup
	}
	content, err := base64.StdEncoding.DecodeString(spec.Mobileconfig)
	if err != nil {
		return nil, invalid()
	}
	return content, nil
}
