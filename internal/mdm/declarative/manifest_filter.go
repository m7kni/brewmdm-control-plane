package declarative

import (
	"errors"
	"fmt"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// EligibleManifestRows returns the assigned current revisions one enrolment may
// be served: the declaration type, every payload key, array element and choice
// must be supported on the complete target, and the client must advertise the
// type. Capability is Apple's per-type advertisement, so it cannot stand in for
// the key rules: a beta-only key of an advertised type is withheld here.
func EligibleManifestRows(rows []mdmdb.GetMDMDeclarativeManifestRow, capabilities ClientCapabilities, target schema.Target) ([]mdmdb.GetMDMDeclarativeManifestRow, error) {
	return manifestRows(rows, capabilities.Permits, target)
}

// manifestRows applies every rule of EligibleManifestRows, with permits as the
// client's advertisement.
func manifestRows(rows []mdmdb.GetMDMDeclarativeManifestRow, permits func(class, declarationType string) bool, target schema.Target) ([]mdmdb.GetMDMDeclarativeManifestRow, error) {
	eligible := make([]mdmdb.GetMDMDeclarativeManifestRow, 0, len(rows))
	hasPlatformSSO := false
	// unknown and withheld count the rows with no item in the pinned schema and
	// the rows Apple's support rules refuse on this target.
	unknown, withheld := 0, 0
	for _, row := range rows {
		if strings.HasPrefix(row.Identifier, updateenforcement.LatestIOSSourcePrefix) && (target.OS != "iOS" || target.Enrollment != "supervised") {
			withheld++
			continue
		}
		if target.OS != "macOS" && row.DeclarationType == updateenforcement.DeclarationType && latestMacUpdateSource(row.Identifier) {
			withheld++
			continue
		}
		err := schema.Validate(schema.FamilyDeclaration, row.DeclarationType, target)
		if targetLevelValidationFailure(err) {
			return nil, err
		}
		if err != nil {
			if isUnknownSchemaItem(err) {
				unknown++
			} else {
				withheld++
			}
			continue
		}
		// The native catalogue offer needs the system install view, which has a
		// later floor than the package declaration used by other producers.
		if row.DeclarationType == optionalPackageType && strings.HasPrefix(row.Identifier, OptionalPackagePrefix) && !SupportsPackageSystemView(target.OSVersion) {
			withheld++
			continue
		}
		if !permits(row.DeclarationClass, row.DeclarationType) {
			continue
		}
		supported, err := rowPayloadSupported(row, target)
		if err != nil {
			return nil, err
		}
		if !supported {
			withheld++
			continue
		}
		// Existing and all-devices assignments may predate validation. The
		// manifest query orders them by identifier, so keep one stable entry.
		if row.DeclarationType == extensibleSSOType && schema.Apple27_3OrLater(target) {
			payload, _ := decodeDeclarationPayload(row.Payload)
			if payload["PlatformSSO"] != nil {
				if hasPlatformSSO {
					withheld++
					continue
				}
				hasPlatformSSO = true
			}
		}
		eligible = append(eligible, row)
	}
	// With nothing left but unknown types there is no verdict to act on. A row
	// the support rules withheld is one: an unknown type beside it must not keep
	// it served.
	if len(eligible) == 0 && unknown > 0 && withheld == 0 {
		return nil, errors.New("all declarative manifest rows have unknown declaration types")
	}
	// A capability/target change must not expose half of a route-owned chain.
	// Older configuration-only assignments stay withheld until route repair.
	types := make(map[string]string, len(eligible))
	for _, row := range eligible {
		types[row.Identifier] = row.DeclarationType
	}
	// An asset-backed profile is only usable as a complete chain.
	for _, row := range eligible {
		if row.DeclarationType != "com.apple.configuration.legacy" && row.DeclarationType != interactiveProfile {
			continue
		}
		payload, _ := decodeDeclarationPayload(row.Payload)
		if ref, ok := payload["ProfileAssetReference"].(string); ok && (ref != row.Identifier+".asset" || types[ref] != dataAssetType) {
			delete(types, row.Identifier)
		}
	}
	// Withdrawing a release-gated configuration must also withdraw its activation.
	withheldConfigurations := map[string]bool{}
	for _, row := range rows {
		switch row.DeclarationType {
		case "com.apple.configuration.battery.settings", "com.apple.configuration.siri.settings", extensibleSSOType, "com.apple.configuration.account.exchange":
			if _, included := types[row.Identifier]; !included {
				withheldConfigurations[row.Identifier] = true
			}
		}
	}
	complete := eligible[:0]
	for _, row := range eligible {
		if types[row.Identifier] == "" {
			continue
		}
		if row.DeclarationType == dataAssetType && strings.HasPrefix(row.Identifier, "com.brewmdm.profile.") {
			config := strings.TrimSuffix(row.Identifier, ".asset")
			if types[config] == "" || types[ProfileRouteActivationIdentifier(config)] != "com.apple.activation.simple" {
				continue
			}
		}
		if row.DeclarationType == "com.apple.activation.simple" && referencesWithheldConfiguration(row.Payload, withheldConfigurations) {
			continue
		}
		if partner, declarationType, chained := chainPartner(row.DeclarationType, row.Identifier); chained && types[partner] != declarationType {
			continue
		}
		complete = append(complete, row)
	}
	return complete, nil
}

func referencesWithheldConfiguration(raw []byte, withheld map[string]bool) bool {
	if len(withheld) == 0 {
		return false
	}
	payload, err := decodeDeclarationPayload(raw)
	if err != nil {
		return false
	}
	configs, _ := payload["StandardConfigurations"].([]any)
	for _, value := range configs {
		if identifier, ok := value.(string); ok && withheld[identifier] {
			return true
		}
	}
	return false
}

// chainPartner names the one other declaration a route-owned declaration is
// served with, and the type it must have.
func chainPartner(declarationType, identifier string) (partner, partnerType string, chained bool) {
	const activation = "com.apple.activation.simple"
	switch declarationType {
	case updateenforcement.DeclarationType:
		return identifier + iosUpdateActivationSuffix, activation, latestUpdateSource(identifier)
	case "com.apple.configuration.legacy", interactiveProfile:
		return ProfileRouteActivationIdentifier(identifier), activation, true
	case optionalPackageType:
		return identifier + ".activation", activation, strings.HasPrefix(identifier, agentPackagePrefix) || strings.HasPrefix(identifier, OptionalPackagePrefix)
	case managedAppDeclarationType:
		return identifier + ".activation", activation, strings.HasPrefix(identifier, ManagedAppPrefix)
	case statusSubscriptionType:
		return identifier + ".activation", activation, true
	case activation:
		if strings.HasPrefix(identifier, "com.brewmdm.profile.") && strings.HasSuffix(identifier, ".interactive.activation") {
			return strings.TrimSuffix(identifier, ".activation"), interactiveProfile, true
		}
		if source, ok := strings.CutSuffix(identifier, iosUpdateActivationSuffix); ok && latestUpdateSource(source) {
			return source, updateenforcement.DeclarationType, true
		}
		for _, route := range []struct{ prefix, configuration string }{
			{"com.brewmdm.profile.", "com.apple.configuration.legacy"},
			{agentPackagePrefix, optionalPackageType},
			{OptionalPackagePrefix, optionalPackageType},
			{ManagedAppPrefix, managedAppDeclarationType},
			{statusSubscriptionPrefix, statusSubscriptionType},
		} {
			if strings.HasPrefix(identifier, route.prefix) {
				return strings.TrimSuffix(identifier, ".activation"), route.configuration, true
			}
		}
	}
	return "", "", false
}

// rowPayloadSupported judges a stored payload. The column is never null, so an
// empty payload is a caller with no keys to judge; one that is not an object
// cannot be proved supported.
func rowPayloadSupported(row mdmdb.GetMDMDeclarativeManifestRow, target schema.Target) (bool, error) {
	if len(row.Payload) == 0 {
		return true, nil
	}
	payload, err := decodeDeclarationPayload(row.Payload)
	if err != nil || nonPublicBetaProgramme(row.DeclarationType, payload) {
		return false, nil
	}
	return payloadSupported(row.DeclarationType, payload, target)
}

func targetLevelValidationFailure(err error) bool {
	return err != nil && (err.Error() == "invalid MDM validation target" || err.Error() == "invalid MDM target OS version")
}
func isUnknownSchemaItem(err error) bool {
	return err != nil && len(err.Error()) >= len("mdm schema item ") && fmt.Sprintf("%v", err) != "" && containsUnknown(err.Error())
}
func containsUnknown(value string) bool {
	for i := 0; i+len(" is unknown") <= len(value); i++ {
		if value[i:i+len(" is unknown")] == " is unknown" {
			return true
		}
	}
	return false
}
