package benchmark

import (
	"crypto/sha256"
	"errors"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

var errMapping = errors.New("benchmark mapping is invalid")

// validationProfileBytes bounds the transient profile rendered only to run
// the product validator; it is the same bound the profile stores use.
const validationProfileBytes = 16 << 20

// validationNamespace derives the transient profile's identifiers, so the
// rendered bytes are deterministic. They are never stored or delivered.
var validationNamespace = uuid.NewSHA1(uuid.NameSpaceURL, []byte("https://brewmdm.invalid/benchmark-validation"))

// validatePosture requires the binding to name an existing posture rule
// exactly: the policy at its current version, a rule of it, the fact that
// rule judges, and a fact BrewMDM collects. A rule whose fact is not
// collected always evaluates unknown, so it is not a posture check.
func validatePosture(binding PostureBinding) error {
	for _, policy := range posture.Policies() {
		if policy.ID != binding.PolicyID {
			continue
		}
		if policy.Platform != "macos" || policy.Version != binding.PolicyVersion {
			return errMapping
		}
		for _, rule := range policy.Rules {
			if rule.ID == binding.RuleID {
				if rule.Fact != binding.Fact || !rule.Collected {
					return errMapping
				}
				return nil
			}
		}
		return errMapping
	}
	return errMapping
}

// validateConfiguration checks a configuration intent against the pinned
// Apple schema (the payload root and every key, under the canonical schema
// selector, for the declared target), the generated key types, and the
// product profile validator on a transient rendering. It returns the intent
// with its keys in canonical path order.
func validateConfiguration(ruleID string, configuration Configuration) (Configuration, error) {
	if configuration.Family != string(schema.FamilyProfile) || configuration.Schema == "" || configuration.PayloadType == "" || len(configuration.Keys) == 0 {
		return Configuration{}, errMapping
	}
	target := configuration.Target
	if target.OS != "macOS" || !versionPattern.MatchString(target.OSVersion) {
		return Configuration{}, errMapping
	}
	schemaTarget := schema.Target{
		OS: target.OS, OSVersion: target.OSVersion, Channel: target.Channel, Enrollment: target.Enrollment, Scope: target.Scope,
		Platform: "macos", ModelFamily: "Mac", SupervisionKnown: true, Supervised: target.Supervised,
	}
	family := schema.Family(configuration.Family)
	if err := schema.ValidateKey(family, configuration.PayloadType, "", schemaTarget, configuration.Schema); err != nil {
		return Configuration{}, errMapping
	}
	descriptor, found, err := schema.LookupBuilderDescriptor(configuration.Family, configuration.Schema)
	if err != nil || !found || descriptor.AppleRevision != schema.AppleDeviceManagementRevision || descriptor.Type.PayloadType != configuration.PayloadType {
		return Configuration{}, errMapping
	}
	keys := make([]Setting, 0, len(configuration.Keys))
	payload := map[string]any{}
	for _, setting := range configuration.Keys {
		if setting.Boolean == nil || setting.Path == "" || strings.Contains(setting.Path, ".") {
			return Configuration{}, errMapping
		}
		if _, duplicate := payload[setting.Path]; duplicate {
			return Configuration{}, errMapping
		}
		if err := schema.ValidateKey(family, configuration.PayloadType, setting.Path, schemaTarget, configuration.Schema); err != nil {
			return Configuration{}, errMapping
		}
		if !booleanField(descriptor.Type.Fields, setting.Path) {
			return Configuration{}, errMapping
		}
		if err := schema.UserEnrollmentRefusal(family, configuration.PayloadType, [][]string{{setting.Path}}, schemaTarget); err != nil {
			return Configuration{}, errMapping
		}
		value := *setting.Boolean
		payload[setting.Path] = value
		keys = append(keys, Setting{Path: setting.Path, Boolean: &value})
	}
	slices.SortFunc(keys, func(a, b Setting) int { return strings.Compare(a.Path, b.Path) })
	if err := validateRendered(ruleID, configuration.PayloadType, payload, schemaTarget); err != nil {
		return Configuration{}, errMapping
	}
	configuration.Keys = keys
	return configuration, nil
}

func booleanField(fields []schema.BuilderField, path string) bool {
	for _, field := range fields {
		if field.Path == path {
			return field.ValueType == "boolean" && !field.ArrayItem
		}
	}
	return false
}

// validateRendered renders the intent as one unsigned profile in memory and
// runs the product validator on it with the intent's target.
func validateRendered(ruleID, payloadType string, keys map[string]any, target schema.Target) error {
	digest := sha256.Sum256([]byte(ruleID))
	identifier := "com.brewmdm.benchmark-validation." + strings.ReplaceAll(ruleID, "_", "-")
	payload := map[string]any{
		"PayloadType": payloadType, "PayloadVersion": 1, "PayloadIdentifier": identifier + ".payload",
		"PayloadUUID": uuid.NewSHA1(validationNamespace, append(digest[:], 'p')).String(),
	}
	for key, value := range keys {
		payload[key] = value
	}
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier,
		"PayloadUUID":    uuid.NewSHA1(validationNamespace, append(digest[:], 'c')).String(),
		"PayloadContent": []any{payload},
	})
	if err != nil {
		return err
	}
	validator, err := profiles.NewValidator(validationProfileBytes)
	if err != nil {
		return err
	}
	_, err = validator.Validate(raw, target)
	return err
}
