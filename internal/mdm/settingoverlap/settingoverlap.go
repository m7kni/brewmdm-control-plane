// Package settingoverlap finds settings that two assigned payloads for the same
// device both set: a declaration and a profile, two profiles of one payload
// type, or two settings declarations of one type. Apple applies the same rules
// as when several profiles deliver one setting, so the outcome on the device is
// the merge or precedence Apple defines for that setting, never a choice
// BrewMDM makes. Overlaps are reported as warnings; nothing here refuses an
// assignment.
//
// The result is value-free: it names the payloads and the keys they set, never
// a value or a digest of one.
//
// It also finds single-copy clashes: two profiles that each carry a payload
// type Apple allows only once on an iPhone or iPad. There nothing merges, so
// the second profile does not install.
package settingoverlap

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

// Payload kinds.
const (
	KindDeclaration = "declaration"
	KindProfile     = "profile"
)

// Setting is one key a payload sets. Canonical names the setting across
// payload families: two settings with one Canonical name are the same device
// setting. Type and Key are as written in the payload (the Apple declaration
// type or profile payload type, and the dotted key path).
type Setting struct {
	Canonical string
	Type      string
	Key       string
}

// Payload is one assigned declaration or profile with the settings it sets.
// ID is the assignment id the configuration read lists the payload under.
type Payload struct {
	Kind       string
	ID         string
	Identifier string
	Name       *string
	Settings   []Setting
	// PayloadTypes are the profile payload types a profile carries.
	PayloadTypes []string
}

// Source names one payload that sets an overlapping setting, and the key as
// that payload writes it.
type Source struct {
	Kind       string  `json:"kind"`
	ID         string  `json:"id"`
	Identifier string  `json:"identifier"`
	Name       *string `json:"name"`
	Type       string  `json:"type"`
	Key        string  `json:"key"`
}

// Overlap is one setting that two or more assigned payloads set.
type Overlap struct {
	Setting string   `json:"setting"`
	Sources []Source `json:"sources"`
}

// equivalent is one Apple setting that a declaration and a profile payload
// both carry under different keys. Apple's passcode guidance says a profile
// and a declaration that both set passcode policy are merged, strictest wins;
// other aliases are restrictions with a matching setting in Apple's pinned
// declaration schemas. Do not infer aliases from similar names alone.
type equivalent struct {
	declarationType, declarationKey string
	profileType                     string
	profileKeys                     []string
}

const (
	deviceLockDeclaration     = "com.apple.configuration.passcode.settings"
	deviceLockProfile         = "com.apple.mobiledevice.passwordpolicy"
	softwareUpdateDeclaration = "com.apple.configuration.softwareupdate.settings"
	siriDeclaration           = "com.apple.configuration.siri.settings"
	keyboardDeclaration       = "com.apple.configuration.keyboard.settings"
	intelligenceDeclaration   = "com.apple.configuration.intelligence.settings"
	externalIntelligence      = "com.apple.configuration.external-intelligence.settings"
	safariDeclaration         = "com.apple.configuration.safari.settings"
	restrictionsProfile       = "com.apple.applicationaccess"
	managedPreferences        = "com.apple.ManagedClient.preferences"
)

var equivalents = []equivalent{
	{deviceLockDeclaration, "RequirePasscode", deviceLockProfile, []string{"forcePIN"}},
	{deviceLockDeclaration, "RequireAlphanumericPasscode", deviceLockProfile, []string{"requireAlphanumeric"}},
	{deviceLockDeclaration, "RequireComplexPasscode", deviceLockProfile, []string{"allowSimple"}},
	{deviceLockDeclaration, "MinimumLength", deviceLockProfile, []string{"minLength"}},
	{deviceLockDeclaration, "MinimumComplexCharacters", deviceLockProfile, []string{"minComplexChars"}},
	{deviceLockDeclaration, "MaximumFailedAttempts", deviceLockProfile, []string{"maxFailedAttempts"}},
	{deviceLockDeclaration, "FailedAttemptsResetInMinutes", deviceLockProfile, []string{"minutesUntilFailedLoginReset"}},
	{deviceLockDeclaration, "MaximumGracePeriodInMinutes", deviceLockProfile, []string{"maxGracePeriod"}},
	{deviceLockDeclaration, "MaximumInactivityInMinutes", deviceLockProfile, []string{"maxInactivity"}},
	{deviceLockDeclaration, "MaximumPasscodeAgeInDays", deviceLockProfile, []string{"maxPINAgeInDays"}},
	{deviceLockDeclaration, "PasscodeReuseLimit", deviceLockProfile, []string{"pinHistory"}},
	{deviceLockDeclaration, "ChangeAtNextAuth", deviceLockProfile, []string{"changeAtNextAuth"}},
	{deviceLockDeclaration, "CustomRegex", deviceLockProfile, []string{"customRegex"}},
	{softwareUpdateDeclaration, "Deferrals.CombinedPeriodInDays", restrictionsProfile, []string{"enforcedSoftwareUpdateDelay"}},
	{softwareUpdateDeclaration, "Deferrals.MajorPeriodInDays", restrictionsProfile, []string{"forceDelayedMajorSoftwareUpdates", "enforcedSoftwareUpdateMajorOSDeferredInstallDelay"}},
	{softwareUpdateDeclaration, "Deferrals.MinorPeriodInDays", restrictionsProfile, []string{"forceDelayedSoftwareUpdates", "enforcedSoftwareUpdateMinorOSDeferredInstallDelay"}},
	{softwareUpdateDeclaration, "Deferrals.SystemPeriodInDays", restrictionsProfile, []string{"forceDelayedAppSoftwareUpdates", "enforcedSoftwareUpdateNonOSDeferredInstallDelay"}},
	{softwareUpdateDeclaration, "RapidSecurityResponse.Enable", restrictionsProfile, []string{"allowRapidSecurityResponseInstallation"}},
	{softwareUpdateDeclaration, "RapidSecurityResponse.EnableRollback", restrictionsProfile, []string{"allowRapidSecurityResponseRemoval"}},
	{siriDeclaration, "Enabled", restrictionsProfile, []string{"allowAssistant"}},
	{siriDeclaration, "AllowSiriAI", restrictionsProfile, []string{"allowSiriAI"}},
	{siriDeclaration, "AllowUserGeneratedContent", restrictionsProfile, []string{"allowAssistantUserGeneratedContent"}},
	{siriDeclaration, "AllowWhileLocked", restrictionsProfile, []string{"allowAssistantWhileLocked"}},
	{siriDeclaration, "ForceProfanityFilter", restrictionsProfile, []string{"forceAssistantProfanityFilter"}},
	{keyboardDeclaration, "AllowAutoCorrection", restrictionsProfile, []string{"allowAutoCorrection"}},
	{keyboardDeclaration, "AllowDefinitionLookup", restrictionsProfile, []string{"allowDefinitionLookup"}},
	{keyboardDeclaration, "AllowDictation", restrictionsProfile, []string{"allowDictation"}},
	{keyboardDeclaration, "AllowPredictiveText", restrictionsProfile, []string{"allowPredictiveKeyboard"}},
	{keyboardDeclaration, "AllowSlideToType", restrictionsProfile, []string{"allowContinuousPathKeyboard"}},
	{keyboardDeclaration, "AllowSpellCheck", restrictionsProfile, []string{"allowSpellCheck"}},
	{keyboardDeclaration, "AllowTextReplacement", restrictionsProfile, []string{"allowKeyboardShortcuts"}},
	{intelligenceDeclaration, "AllowAppleIntelligenceReport", restrictionsProfile, []string{"allowAppleIntelligenceReport"}},
	{intelligenceDeclaration, "AllowGenmoji", restrictionsProfile, []string{"allowGenmoji"}},
	{intelligenceDeclaration, "AllowImagePlayground", restrictionsProfile, []string{"allowImagePlayground"}},
	{intelligenceDeclaration, "AllowImageWand", restrictionsProfile, []string{"allowImageWand"}},
	{intelligenceDeclaration, "AllowPersonalizedHandwritingResults", restrictionsProfile, []string{"allowPersonalizedHandwritingResults"}},
	{intelligenceDeclaration, "AllowVisualIntelligenceSummary", restrictionsProfile, []string{"allowVisualIntelligenceSummary"}},
	{intelligenceDeclaration, "AllowWritingTools", restrictionsProfile, []string{"allowWritingTools"}},
	{intelligenceDeclaration, "Apps.Mail.AllowSmartReplies", restrictionsProfile, []string{"allowMailSmartReplies"}},
	{intelligenceDeclaration, "Apps.Mail.AllowSummary", restrictionsProfile, []string{"allowMailSummary"}},
	{intelligenceDeclaration, "Apps.Notes.AllowTranscription", restrictionsProfile, []string{"allowNotesTranscription"}},
	{intelligenceDeclaration, "Apps.Notes.AllowTranscriptionSummary", restrictionsProfile, []string{"allowNotesTranscriptionSummary"}},
	{intelligenceDeclaration, "Apps.Safari.AllowSummary", restrictionsProfile, []string{"allowSafariSummary"}},
	{intelligenceDeclaration, "ForceOnDeviceOnlyDictation", restrictionsProfile, []string{"forceOnDeviceOnlyDictation"}},
	{intelligenceDeclaration, "ForceOnDeviceOnlyTranslation", restrictionsProfile, []string{"forceOnDeviceOnlyTranslation"}},
	{externalIntelligence, "Enabled", restrictionsProfile, []string{"allowExternalIntelligenceIntegrations"}},
	{externalIntelligence, "AllowSignIn", restrictionsProfile, []string{"allowExternalIntelligenceIntegrationsSignIn"}},
	{externalIntelligence, "AllowedWorkspaceIDs", restrictionsProfile, []string{"allowedExternalIntelligenceWorkspaceIDs"}},
	{safariDeclaration, "AllowHistoryClearing", restrictionsProfile, []string{"allowSafariHistoryClearing"}},
	{safariDeclaration, "AllowJavaScript", restrictionsProfile, []string{"safariAllowJavaScript"}},
	{safariDeclaration, "AllowPrivateBrowsing", restrictionsProfile, []string{"allowSafariPrivateBrowsing"}},
	{safariDeclaration, "AllowPopups", restrictionsProfile, []string{"safariAllowPopups"}},
	{safariDeclaration, "AllowDisablingFraudWarning", restrictionsProfile, []string{"safariForceFraudWarning"}},
}

// independentProfileTypes are payload types Apple installs as separate
// instances side by side (accounts, certificates, networks, web clips, fonts)
// or merges across profiles (privacy preferences, managed login items,
// notifications on macOS). Two of them setting one key is not a setting
// overlap. On iPhone and iPad notifications are single-copy, which
// SingleCopyClashes reports.
var independentProfileTypes = map[string]bool{
	"com.apple.security.root": true, "com.apple.security.pkcs1": true, "com.apple.security.pem": true,
	"com.apple.security.pkcs12": true, "com.apple.security.scep": true, "com.apple.security.acme": true,
	"com.apple.mail.managed": true, "com.apple.eas.account": true, "com.apple.caldav.account": true,
	"com.apple.carddav.account": true, "com.apple.ldap.account": true, "com.apple.subscribedcalendar.account": true,
	"com.apple.google-oauth": true, "com.apple.wifi.managed": true, "com.apple.vpn.managed": true,
	"com.apple.vpn.managed.applayer": true, "com.apple.webClip.managed": true, "com.apple.font": true,
	"com.apple.TCC.configuration-profile-policy": true, "com.apple.servicemanagement": true,
	"com.apple.notificationsettings": true,
}

func canonical(kind, key string) string { return kind + "/" + key }

type appleKeyFacts struct {
	known, hasChildren bool
}

// appleKeys is every payload key Apple's schema defines, by family, payload
// type and wire path. Only these keys are compared or named: an unknown key
// may be operator-authored text.
var appleKeys = sync.OnceValue(func() map[string]appleKeyFacts {
	out := map[string]appleKeyFacts{}
	for _, item := range schema.Items {
		if (item.Family == schema.FamilyProfile || item.Family == schema.FamilyDeclaration) && len(item.Segments) > 0 {
			key := schemaKey(item.Family, item.Name, item.Segments)
			facts := out[key]
			facts.known = true
			out[key] = facts
			if len(item.Segments) > 1 {
				parent := schemaKey(item.Family, item.Name, item.Segments[:len(item.Segments)-1])
				facts := out[parent]
				facts.hasChildren = true
				out[parent] = facts
			}
		}
	}
	return out
})

func schemaKey(family schema.Family, payloadType string, segments []string) string {
	return string(family) + "\x00" + payloadType + "\x00" + strings.Join(segments, "\x00")
}

func appleKey(family schema.Family, payloadType string, segments ...string) bool {
	return appleKeys()[schemaKey(family, payloadType, segments)].known
}

// profileCanonical maps a profile (type, key) onto its declaration setting
// when Apple carries the setting in both families.
var profileCanonical = func() map[string]string {
	out := map[string]string{}
	for _, e := range equivalents {
		if !appleKey(schema.FamilyDeclaration, e.declarationType, strings.Split(e.declarationKey, ".")...) {
			continue
		}
		for _, key := range e.profileKeys {
			out[canonical(e.profileType, key)] = canonical(e.declarationType, e.declarationKey)
		}
	}
	return out
}()

// Read is what one payload's comparison covers. Settings are the settings it
// sets that can be compared. Skipped is true when the payload also sets
// something the comparison does not cover (a key Apple's schema does not
// define, such as a custom preference domain). Opaque is true when its settings
// cannot be read at all: a profile that does not parse, an encrypted profile,
// or a declaration that only points at a profile. An opaque payload sets
// nothing that can be named, which is not proof that it sets nothing.
// Domains is true when the payload carries managed preference domains, which
// can force any setting an application or the system reads from preferences
// and are not compared key by key: it may set what another payload sets even
// though Settings does not say so.
type Read struct {
	Settings []Setting
	Skipped  bool
	Opaque   bool
	Domains  bool
	// PayloadTypes are the distinct payload types a profile carries, sorted,
	// whether or not their settings are compared.
	PayloadTypes []string
}

// legacyProfileDeclarations deliver a whole profile by reference.
var legacyProfileDeclarations = map[string]bool{
	"com.apple.configuration.legacy":             true,
	"com.apple.configuration.legacy.interactive": true,
}

// DeclarationSettings lists the settings one configuration declaration sets
// (ReadDeclaration without its coverage).
func DeclarationSettings(class, declarationType string, payload []byte) []Setting {
	return ReadDeclaration(class, declarationType, payload).Settings
}

// ReadDeclaration lists the settings one configuration declaration sets. Only
// settings declarations take part: Apple names the single-domain ones
// "*.settings"; accounts, certificates and other instance-style declarations
// coexist by design and set nothing to compare. A legacy profile declaration is
// opaque, and so is a payload that is not a JSON object.
func ReadDeclaration(class, declarationType string, payload []byte) Read {
	if class != "configuration" {
		return Read{}
	}
	if legacyProfileDeclarations[declarationType] {
		return Read{Opaque: true}
	}
	if !strings.HasSuffix(declarationType, ".settings") {
		return Read{}
	}
	var document map[string]any
	if json.Unmarshal(payload, &document) != nil || document == nil {
		return Read{Opaque: true}
	}
	// Only split dictionaries that contain cross-family aliases. Compare their
	// Apple-defined leaves independently so two settings in the same section
	// do not look like the same setting, even when one has no profile alias.
	nested := map[string]bool{}
	for _, e := range equivalents {
		if top, _, split := strings.Cut(e.declarationKey, "."); split && e.declarationType == declarationType {
			nested[top] = true
		}
	}
	var out Read
	for key, value := range document {
		out.readDeclarationKey(declarationType, []string{key}, value, nested[key])
	}
	sortSettings(out.Settings)
	return out
}

func (out *Read) readDeclarationKey(declarationType string, path []string, value any, split bool) {
	facts := appleKeys()[schemaKey(schema.FamilyDeclaration, declarationType, path)]
	if !facts.known {
		out.Skipped = true
		return
	}
	if split && facts.hasChildren {
		object, ok := value.(map[string]any)
		if !ok {
			out.Skipped = true
			return
		}
		for key, child := range object {
			out.readDeclarationKey(declarationType, append(path, key), child, true)
		}
		return
	}
	key := strings.Join(path, ".")
	out.Settings = append(out.Settings, Setting{Canonical: canonical(declarationType, key), Type: declarationType, Key: key})
}

// ProfileSettings lists the settings one stored configuration profile sets
// (ReadProfile without its coverage).
func ProfileSettings(raw []byte) []Setting { return ReadProfile(raw).Settings }

// ReadProfile lists the settings one stored configuration profile sets: each
// payload's top-level keys other than the payload envelope. A signed profile is
// read through its signature. A profile that cannot be read is opaque: uploads
// are validated before they are stored, so this is not expected.
func ReadProfile(raw []byte) Read {
	var document struct {
		PayloadContent []map[string]any `plist:"PayloadContent"`
		Encrypted      any              `plist:"EncryptedPayloadContent"`
	}
	if plist.Unmarshal(raw, &document) != nil {
		signed, err := pkcs7.Parse(raw)
		if err != nil || len(signed.Content) == 0 || plist.Unmarshal(signed.Content, &document) != nil {
			return Read{Opaque: true}
		}
	}
	out := Read{Opaque: document.Encrypted != nil}
	for _, payload := range document.PayloadContent {
		payloadType, _ := payload["PayloadType"].(string)
		if payloadType != "" && !slices.Contains(out.PayloadTypes, payloadType) {
			out.PayloadTypes = append(out.PayloadTypes, payloadType)
		}
		if independentProfileTypes[payloadType] {
			continue
		}
		if payloadType == managedPreferences {
			out.Domains = true
		}
		for key := range payload {
			if schema.IsProfileEnvelopeKey(key) {
				continue
			}
			if payloadType == "" || !appleKey(schema.FamilyProfile, payloadType, key) {
				out.Skipped = true
				continue
			}
			if payloadType == managedPreferences {
				// Its one Apple key holds whole preference domains, which are not
				// compared key by key.
				out.Skipped = true
			}
			name := canonical(payloadType, key)
			if mapped, ok := profileCanonical[name]; ok {
				name = mapped
			}
			out.Settings = append(out.Settings, Setting{Canonical: name, Type: payloadType, Key: key})
		}
	}
	sortSettings(out.Settings)
	slices.Sort(out.PayloadTypes)
	return out
}

func sortSettings(settings []Setting) []Setting {
	sort.Slice(settings, func(i, j int) bool {
		if settings[i].Canonical != settings[j].Canonical {
			return settings[i].Canonical < settings[j].Canonical
		}
		if settings[i].Type != settings[j].Type {
			return settings[i].Type < settings[j].Type
		}
		return settings[i].Key < settings[j].Key
	})
	return settings
}

// Overlaps returns every setting that two or more distinct payloads set,
// sorted by setting. A payload that sets one setting under several keys (two
// restriction keys Apple retires into one deferral) is one source for it, not
// an overlap with itself.
func Overlaps(payloads []Payload) []Overlap {
	bySetting := map[string][]Source{}
	for _, payload := range payloads {
		seen := map[string]bool{}
		for _, setting := range payload.Settings {
			if seen[setting.Canonical] {
				continue
			}
			seen[setting.Canonical] = true
			bySetting[setting.Canonical] = append(bySetting[setting.Canonical], Source{Kind: payload.Kind, ID: payload.ID, Identifier: payload.Identifier, Name: payload.Name, Type: setting.Type, Key: setting.Key})
		}
	}
	out := []Overlap{}
	for setting, sources := range bySetting {
		if len(sources) < 2 {
			continue
		}
		sort.Slice(sources, func(i, j int) bool {
			if sources[i].Kind != sources[j].Kind {
				return sources[i].Kind < sources[j].Kind
			}
			if sources[i].Identifier != sources[j].Identifier {
				return sources[i].Identifier < sources[j].Identifier
			}
			return sources[i].ID < sources[j].ID
		})
		out = append(out, Overlap{Setting: setting, Sources: sources})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Setting < out[j].Setting })
	return out
}

// ClashSource names one profile that carries a clashing payload.
type ClashSource struct {
	Kind       string  `json:"kind"`
	ID         string  `json:"id"`
	Identifier string  `json:"identifier"`
	Name       *string `json:"name"`
}

// Clash is one single-copy payload type that two or more assigned profiles
// carry.
type Clash struct {
	PayloadType string        `json:"payloadType"`
	Sources     []ClashSource `json:"sources"`
}

// SingleCopyClashes returns, for a device of the given platform (mdm_devices'
// word), every payload type that two or more of the profiles carry and Apple
// allows only once there, sorted by type. Only iPhone and iPad are judged.
func SingleCopyClashes(platform string, payloads []Payload) []Clash {
	out := []Clash{}
	if platform != "ios" {
		return out
	}
	byType := map[string][]ClashSource{}
	for _, payload := range payloads {
		if payload.Kind != KindProfile {
			continue
		}
		for _, payloadType := range payload.PayloadTypes {
			if schema.SingleCopyProfilePayload(payloadType, "iOS") {
				byType[payloadType] = append(byType[payloadType], ClashSource{Kind: payload.Kind, ID: payload.ID, Identifier: payload.Identifier, Name: payload.Name})
			}
		}
	}
	for payloadType, sources := range byType {
		if len(sources) < 2 {
			continue
		}
		sort.Slice(sources, func(i, j int) bool {
			if sources[i].Identifier != sources[j].Identifier {
				return sources[i].Identifier < sources[j].Identifier
			}
			return sources[i].ID < sources[j].ID
		})
		out = append(out, Clash{PayloadType: payloadType, Sources: sources})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PayloadType < out[j].PayloadType })
	return out
}

// WithoutClashes drops the overlaps that are between profiles of a clashing
// payload type alone: only one of those profiles installs, so no rule of
// Apple's combines their settings.
func WithoutClashes(overlaps []Overlap, clashes []Clash) []Overlap {
	return slices.DeleteFunc(overlaps, func(overlap Overlap) bool {
		return slices.ContainsFunc(clashes, func(clash Clash) bool {
			return !slices.ContainsFunc(overlap.Sources, func(source Source) bool {
				return source.Kind != KindProfile || source.Type != clash.PayloadType
			})
		})
	})
}

// KnownProfileSetting limits names exposed by history to Apple's schema.
func KnownProfileSetting(kind, key string) bool {
	return appleKey(schema.FamilyProfile, kind, key)
}

// ProfileSettingName returns the corresponding declaration key when the two
// forms describe the same setting. Instance-specific profiles are still
// readable even when they do not participate in overlap detection.
func ProfileSettingName(kind, key string) string {
	name := canonical(kind, key)
	// Deferral switches overlap the duration settings, but a Boolean is
	// not a number of days. Preserve each switch as its own requirement.
	if kind == restrictionsProfile {
		switch key {
		case "forceDelayedSoftwareUpdates", "forceDelayedMajorSoftwareUpdates", "forceDelayedAppSoftwareUpdates":
			return name
		}
	}
	if alias, ok := profileCanonical[name]; ok {
		return alias
	}
	return name
}

// DraftPayload compares only Apple schema keys, never free-form names or values.
func DraftPayload(profile bool, identifier, payloadType string, keys []string) Payload {
	p := Payload{Kind: KindDeclaration, ID: "draft", Identifier: identifier}
	if !profile {
		body := map[string]any{}
		// Use schema segments, as a literal Apple wire key can contain dots.
		// Reconstruct only the object's shape for the saved-body reader.
		selected := map[string]bool{}
		for _, key := range keys {
			selected[key] = true
		}
		for _, item := range schema.Items {
			if item.Family != schema.FamilyDeclaration || item.Name != payloadType || !selected[item.Path] || len(item.Segments) == 0 || slices.Contains(item.Segments, "ANY") {
				continue
			}
			current := body
			for _, part := range item.Segments {
				child, ok := current[part].(map[string]any)
				if !ok {
					child = map[string]any{}
					current[part] = child
				}
				current = child
			}
		}
		raw, _ := json.Marshal(body)
		p.Settings = DeclarationSettings("configuration", payloadType, raw)
		return p
	}
	p.Kind = KindProfile
	for _, key := range keys {
		if schema.IsProfileEnvelopeKey(key) || !appleKey(schema.FamilyProfile, payloadType, key) {
			continue
		}
		name := canonical(payloadType, key)
		if mapped, ok := profileCanonical[name]; ok {
			name = mapped
		}
		p.Settings = append(p.Settings, Setting{Canonical: name, Type: payloadType, Key: key})
	}
	return p
}
