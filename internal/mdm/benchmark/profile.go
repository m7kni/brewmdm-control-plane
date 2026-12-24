package benchmark

import (
	"errors"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// ErrNoConfiguration: the revision has no enforceable rule, so there is no
// configuration to render.
var ErrNoConfiguration = errors.New("benchmark revision has no configuration")

// profileNamespace derives the rendered profile's UUIDs from the revision, so
// the same revision always renders the same bytes and a new one replaces it.
var profileNamespace = uuid.NewSHA1(uuid.NameSpaceURL, []byte("https://brewmdm.invalid/benchmark-configuration"))

// Profile renders the revision's configuration intents as one unsigned
// configuration profile, one payload per payload type, and runs the product
// validator on it for every intent's target. An intent for another macOS
// version than the one the revision was reviewed for refuses the rendering, and
// the profile names that version. It is delivered only through the existing
// profile paths; rendering it changes no target.
func (revision Revision) Profile(displayName string) ([]byte, error) {
	payloads := map[string]map[string]any{}
	var targets []Target
	for _, rule := range revision.rules {
		if rule.Configuration == nil {
			continue
		}
		configuration := rule.Configuration
		if configuration.Family != string(schema.FamilyProfile) || majorVersion(configuration.Target.OSVersion) != majorVersion(revision.document.Baseline.Version) {
			return nil, errMapping
		}
		payload, seen := payloads[configuration.PayloadType]
		if !seen {
			payload = map[string]any{}
			payloads[configuration.PayloadType] = payload
		}
		for _, setting := range configuration.Keys {
			if setting.Boolean == nil {
				return nil, errMapping
			}
			if previous, set := payload[setting.Path]; set && previous != *setting.Boolean {
				return nil, errMapping
			}
			payload[setting.Path] = *setting.Boolean
		}
		if !slices.Contains(targets, configuration.Target) {
			targets = append(targets, configuration.Target)
		}
	}
	if len(payloads) == 0 {
		return nil, ErrNoConfiguration
	}
	if displayName == "" {
		return nil, errMapping
	}
	identifier := "com.brewmdm.benchmark." + strings.Map(func(r rune) rune {
		if r == '_' || r == '.' {
			return '-'
		}
		return r
	}, revision.document.Baseline.ID)
	types := make([]string, 0, len(payloads))
	for payloadType := range payloads {
		types = append(types, payloadType)
	}
	slices.Sort(types)
	content := make([]any, 0, len(types))
	for _, payloadType := range types {
		payload := payloads[payloadType]
		payload["PayloadType"], payload["PayloadVersion"] = payloadType, 1
		payload["PayloadIdentifier"] = identifier + "." + payloadType
		payload["PayloadUUID"] = uuid.NewSHA1(profileNamespace, []byte(revision.id+"\x00"+payloadType)).String()
		payload["PayloadDisplayName"] = displayName
		content = append(content, payload)
	}
	raw, err := plist.MarshalIndent(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier,
		"PayloadUUID":        uuid.NewSHA1(profileNamespace, []byte(revision.id)).String(),
		"PayloadDisplayName": displayName, "PayloadScope": "System",
		"PayloadDescription": "Reviewed for macOS " + majorVersion(revision.document.Baseline.Version) + ".",
		"PayloadContent":     content,
	}, "\t")
	if err != nil {
		return nil, err
	}
	validator, err := profiles.NewValidator(validationProfileBytes)
	if err != nil {
		return nil, err
	}
	for _, target := range targets {
		if _, err := validator.Validate(raw, schema.Target{
			OS: target.OS, OSVersion: target.OSVersion, Channel: target.Channel, Enrollment: target.Enrollment, Scope: target.Scope,
			Platform: "macos", ModelFamily: "Mac", SupervisionKnown: true, Supervised: target.Supervised,
		}); err != nil {
			return nil, errMapping
		}
	}
	return raw, nil
}
