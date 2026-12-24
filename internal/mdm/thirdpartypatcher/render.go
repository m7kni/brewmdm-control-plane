package thirdpartypatcher

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/custompref"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

// Payload names one of the three separately rendered profiles.
type Payload string

// The payloads.
const (
	PayloadPreferences Payload = "preferences"
	PayloadNotifier    Payload = "notifications"
	PayloadAccess      Payload = "available-software-access"
)

// Property is one rendered key and where its value came from.
type Property struct {
	Key    string      `json:"key"`
	Type   string      `json:"type"`
	Value  any         `json:"value"`
	Source Disposition `json:"source"`
}

// Omission is one upstream key left out, with the reason.
type Omission struct {
	Key    string `json:"key"`
	Reason string `json:"reason"`
}

// Profile is one payload as it would be delivered. Raw is nil, and Included
// false, when the payload does not apply; Applies says when it does.
type Profile struct {
	Payload     Payload    `json:"payload"`
	Identifier  string     `json:"identifier"`
	PayloadType string     `json:"payloadType"`
	Included    bool       `json:"included"`
	Applies     string     `json:"applies"`
	Access      []string   `json:"access"`
	SHA256      string     `json:"sha256"`
	Properties  []Property `json:"properties"`
	Raw         []byte     `json:"-"`
}

// Rendered is the whole configuration: the three profiles, what was left out of
// the preferences and why, and the managed labels a delivery must place.
type Rendered struct {
	Profiles      []Profile  `json:"profiles"`
	Omissions     []Omission `json:"omissions"`
	ManagedLabels []string   `json:"managedLabels"`
}

// ProfileDigests are the SHA-256 digests of the three profiles, in hex; an empty
// one means that payload is not included.
type ProfileDigests struct {
	Preferences   string
	Notifications string
	Access        string
}

// Digests are the digests of exactly these profiles.
func (r Rendered) Digests() ProfileDigests {
	byPayload := map[Payload]string{}
	for _, profile := range r.Profiles {
		byPayload[profile.Payload] = profile.SHA256
	}
	return ProfileDigests{Preferences: byPayload[PayloadPreferences], Notifications: byPayload[PayloadNotifier], Access: byPayload[PayloadAccess]}
}

// profileIdentity returns the stable identifiers of one payload. They depend on
// nothing but the payload's name, so every revision replaces the last one, and
// they never come from an upstream sample.
func profileIdentity(payload Payload) (identifier, profileUUID, payloadUUID string) {
	identifier = profiles.ThirdPartyPatcherIdentifierPrefix + string(payload)
	return identifier,
		uuid.NewSHA1(uuid.NameSpaceOID, []byte("brewmdm.third-party-patcher.profile.v1\x00"+identifier)).String(),
		uuid.NewSHA1(uuid.NameSpaceOID, []byte("brewmdm.third-party-patcher.payload.v1\x00"+identifier)).String()
}

// Render builds the profiles canonical settings describe. The bytes are
// deterministic for a release and settings.
func Render(release *Release, settings Settings, limits Limits) (Rendered, error) {
	values, sources, omissions := preferences(release, settings)
	dictionary := make(map[string]custompref.Value, len(values))
	for key, value := range values {
		switch typed := value.(type) {
		case bool:
			dictionary[key] = custompref.Value{Kind: custompref.KindBool, Bool: typed}
		case int64:
			dictionary[key] = custompref.Value{Kind: custompref.KindInteger, Int: typed}
		case string:
			dictionary[key] = custompref.Value{Kind: custompref.KindString, Str: typed}
		default:
			return Rendered{}, fmt.Errorf("%w: %s", ErrInvalid, key)
		}
	}
	validator, err := custompref.New()
	if err != nil {
		return Rendered{}, err
	}
	if err := validator.ValidatePayload(PreferenceDomain, dictionary); err != nil {
		return Rendered{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	rendered := Rendered{Omissions: omissions, ManagedLabels: []string{}}
	for _, keys := range appleUnavailable {
		for _, key := range slices.Sorted(maps.Keys(keys)) {
			rendered.Omissions = append(rendered.Omissions, Omission{Key: key, Reason: keys[key]})
		}
	}
	for _, title := range settings.owned() {
		rendered.ManagedLabels = append(rendered.ManagedLabels, title.Label)
	}
	slices.Sort(rendered.ManagedLabels)

	main, err := build(PayloadPreferences, PreferenceDomain, "Third-Party-Patcher settings", values, limits)
	if err != nil {
		return Rendered{}, err
	}
	main.Applies = "Always: these are the patcher's settings."
	for index := range main.Properties {
		main.Properties[index].Source = sources[main.Properties[index].Key]
	}
	rendered.Profiles = append(rendered.Profiles, main)

	notifier, err := fromExample(PayloadNotifier, release.notifier, notifierType, "NotificationSettings", "Third-Party-Patcher notifications", settings.notifierRuns() && settings.NotifierProfile, limits)
	if err != nil {
		return Rendered{}, err
	}
	notifier.Access = []string{"Notifications from PatcherNotifier (com.gilburns.PatcherNotifier) are on and the employee cannot turn them off: persistent alerts, badges, sounds, the lock screen and Notification Centre. Critical alerts stay off."}
	notifier.Applies = "When a setting makes the notifier run: notifications after a silent install, or installs shown as notifications."
	rendered.Profiles = append(rendered.Profiles, notifier)

	access, err := fromExample(PayloadAccess, release.access, accessType, "Services", "Third-Party-Patcher Available Software access", settings.offers() && settings.AvailableSoftwareAccess, limits)
	if err != nil {
		return Rendered{}, err
	}
	access.Access = []string{"App Management (SystemPolicyAppBundles) is allowed for Available Software (com.gilburns.AvailableSoftware): it may update and delete other apps. It applies only to code that meets the upstream designated requirement, which names the developer's team."}
	access.Applies = "When a title is offered in Available Software and you choose to grant the permission."
	rendered.Profiles = append(rendered.Profiles, access)
	return rendered, nil
}

// preferences is the managed preference dictionary and every omission.
func preferences(release *Release, settings Settings) (map[string]any, map[string]Disposition, []Omission) {
	values := map[string]any{}
	sources := map[string]Disposition{}
	set := func(key string, value any, source Disposition) {
		values[key] = value
		sources[key] = source
	}
	omissions := []Omission{}
	derived := titlePreferences(settings)
	for _, key := range release.Keys {
		mapping, mapped := MapKey(key.Name)
		switch {
		case !mapped:
			omissions = append(omissions, Omission{Key: key.Name, Reason: "Not reviewed for this release."})
		case mapping.Disposition == DispositionExcluded:
			omissions = append(omissions, Omission{Key: key.Name, Reason: mapping.Reason})
		case mapping.Disposition == DispositionFixed:
			set(key.Name, mapping.Value, DispositionFixed)
		case mapping.Disposition == DispositionTitles:
			if value := derived[key.Name]; value != "" {
				set(key.Name, value, DispositionTitles)
			} else {
				omissions = append(omissions, Omission{Key: key.Name, Reason: "No selected title needs it."})
			}
		default:
			value, found := settings.Values[key.Name]
			switch {
			case !found:
				omissions = append(omissions, Omission{Key: key.Name, Reason: controlByKey[key.Name].WhenUnmet})
			case value == "":
				omissions = append(omissions, Omission{Key: key.Name, Reason: "Left empty, so the program's own default applies."})
			default:
				set(key.Name, value, DispositionControl)
			}
		}
	}
	return values, sources, omissions
}

// titlePreferences are the four label lists. Labels keep the selected order,
// which is the order Available Software shows.
func titlePreferences(settings Settings) map[string]string {
	var required, offered, ignored, delays []string
	for _, title := range settings.Titles {
		if title.ManagedBy == ManagedByOther {
			ignored = append(ignored, title.Label)
			continue
		}
		switch title.Install {
		case InstallRequire:
			required = append(required, title.Label)
		case InstallOffer:
			offered = append(offered, title.Label)
		}
		if title.DelayDays != nil {
			delays = append(delays, title.Label+":"+strconv.FormatInt(*title.DelayDays, 10))
		}
	}
	return map[string]string{
		"RequiredLabels": strings.Join(required, " "), "OptionalLabels": strings.Join(offered, " "),
		"IgnoredLabels": strings.Join(ignored, " "), "UpdateDelayOverrides": strings.Join(delays, " "),
	}
}

const (
	notifierType = "com.apple.notificationsettings"
	accessType   = "com.apple.TCC.configuration-profile-policy"
)

// fromExample renders an optional payload from the release's pinned example: the
// one setting member is kept, including a designated code requirement, less any
// key Apple does not define on macOS, and every identity is replaced with
// BrewMDM's own.
func fromExample(payload Payload, example []byte, payloadType, member, displayName string, included bool, limits Limits) (Profile, error) {
	content, err := exampleMember(example, payloadType, member)
	if err != nil {
		return Profile{}, err
	}
	profile, err := build(payload, payloadType, displayName, map[string]any{member: content}, limits)
	if err != nil {
		return Profile{}, err
	}
	for index := range profile.Properties {
		profile.Properties[index].Source = DispositionFixed
	}
	if !included {
		profile.Raw, profile.SHA256, profile.Included = nil, "", false
	}
	return profile, nil
}

// appleUnavailable are example keys Apple's schema does not define on macOS, so
// BrewMDM's profile validator refuses them and macOS ignores them.
var appleUnavailable = map[string]map[string]string{
	notifierType: {
		"GroupingType": "Apple defines notification grouping for iOS only, and macOS ignores it.",
		"PreviewType":  "Apple defines notification previews for iOS only, and macOS ignores it.",
	},
}

func withoutUnavailable(payloadType string, content any) any {
	items, ok := content.([]any)
	if !ok {
		return content
	}
	out := make([]any, 0, len(items))
	for _, item := range items {
		dictionary, ok := item.(map[string]any)
		if !ok {
			out = append(out, item)
			continue
		}
		kept := make(map[string]any, len(dictionary))
		for key, value := range dictionary {
			if appleUnavailable[payloadType][key] == "" {
				kept[key] = value
			}
		}
		out = append(out, kept)
	}
	return out
}

func exampleMember(example []byte, payloadType, member string) (any, error) {
	var container struct {
		PayloadContent []map[string]any
	}
	if err := plist.Unmarshal(example, &container); err != nil || len(container.PayloadContent) != 1 || container.PayloadContent[0]["PayloadType"] != payloadType {
		return nil, fmt.Errorf("%w: %s example", ErrCatalogue, payloadType)
	}
	for key := range container.PayloadContent[0] {
		if key != member && !strings.HasPrefix(key, "Payload") {
			return nil, fmt.Errorf("%w: %s example has an unreviewed %s", ErrCatalogue, payloadType, key)
		}
	}
	content, found := container.PayloadContent[0][member]
	if !found {
		return nil, fmt.Errorf("%w: %s example has no %s", ErrCatalogue, payloadType, member)
	}
	return withoutUnavailable(payloadType, content), nil
}

func build(payload Payload, payloadType, displayName string, values map[string]any, limits Limits, beside ...any) (Profile, error) {
	identifier, profileUUID, payloadUUID := profileIdentity(payload)
	return buildAs(identifier, profileUUID, payloadUUID, payload, payloadType, displayName, values, limits, beside...)
}

// buildAs renders one payload of values. The payloads in beside are complete and
// follow it in the same profile.
func buildAs(identifier, profileUUID, payloadUUID string, payload Payload, payloadType, displayName string, values map[string]any, limits Limits, beside ...any) (Profile, error) {
	content := make(map[string]any, len(values)+4)
	profile := Profile{Payload: payload, Identifier: identifier, PayloadType: payloadType, Included: true, Access: []string{}, Properties: []Property{}}
	for _, key := range sortedKeys(values) {
		content[key] = values[key]
		profile.Properties = append(profile.Properties, Property{Key: key, Type: propertyType(values[key]), Value: values[key]})
	}
	content["PayloadType"] = payloadType
	content["PayloadVersion"] = 1
	content["PayloadIdentifier"] = identifier + ".payload"
	content["PayloadUUID"] = payloadUUID
	content["PayloadDisplayName"] = displayName
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadScope": "System",
		"PayloadIdentifier": identifier, "PayloadUUID": profileUUID,
		"PayloadDisplayName": displayName, "PayloadContent": append([]any{content}, beside...),
	})
	if err != nil || len(raw) > limits.ProfileBytes {
		return Profile{}, fmt.Errorf("%w: profile", ErrInvalid)
	}
	sum := sha256.Sum256(raw)
	profile.Raw, profile.SHA256 = raw, hex.EncodeToString(sum[:])
	return profile, nil
}

func propertyType(value any) string {
	switch value.(type) {
	case bool:
		return "boolean"
	case int64, uint64:
		return "integer"
	case string:
		return "string"
	case []any:
		return "array"
	default:
		return "dictionary"
	}
}
