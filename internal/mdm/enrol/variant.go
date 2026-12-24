package enrol

import (
	"fmt"
	"slices"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// Platform is the Apple OS family an enrolment profile is composed for. The
// values are the generated schema's OS names: one iOS family covers iPhone
// and iPad.
type Platform string

const (
	PlatformMacOS    Platform = "macOS"
	PlatformIOS      Platform = "iOS"
	PlatformTVOS     Platform = "tvOS"
	PlatformVisionOS Platform = "visionOS"
)

// Valid reports whether the generator supports platform. watchOS requires a
// separate paired-iPhone enrolment flow, not a downloadable profile.
func (platform Platform) Valid() bool {
	switch platform {
	case PlatformMacOS, PlatformIOS, PlatformTVOS, PlatformVisionOS:
		return true
	}
	return false
}

// Mode is the enrolment row of the mode matrix.
type Mode string

const (
	// ModeOTA is profile-based Device Enrollment: a downloaded profile.
	ModeOTA Mode = "ota"
	// ModeADE is Automated Device Enrollment from Apple Business.
	ModeADE Mode = "ade"
	// ModeADDE is account-driven Device Enrollment.
	ModeADDE Mode = "adde"
	// ModeBYOD is account-driven User Enrollment.
	ModeBYOD Mode = "byod"
)

// Variant is one cell of the mode matrix.
type Variant struct {
	Mode     Mode
	Platform Platform
	// Set only by ADE issuance for a reserved Return to Service successor.
	returnEscrow bool
}

var (
	VariantOTAMacOS = Variant{Mode: ModeOTA, Platform: PlatformMacOS}
	VariantOTAIOS   = Variant{Mode: ModeOTA, Platform: PlatformIOS}
)

// OTAVariant is the downloadable profile for platform.
func OTAVariant(platform Platform) (Variant, error) {
	if !platform.Valid() {
		return Variant{}, fmt.Errorf("%w: unsupported enrolment platform", errInvalidConfig)
	}
	return Variant{Mode: ModeOTA, Platform: platform}, nil
}

// String names the variant, for example "ota-macOS".
func (variant Variant) String() string { return string(variant.Mode) + "-" + string(variant.Platform) }

func (variant Variant) valid() bool {
	if variant.returnEscrow && (variant.Mode != ModeADE || variant.Platform != PlatformIOS) {
		return false
	}
	switch variant.Mode {
	case modeWatch:
		return variant.Platform == "watchOS"
	case ModeOTA, ModeADE:
		return variant.Platform.Valid()
	case ModeADDE, ModeBYOD:
		// Apple's schema marks account-driven keys unavailable on Apple TV.
		return variant.Platform.Valid() && variant.Platform != PlatformTVOS
	}
	return false
}

func (variant Variant) accountDriven() bool {
	return variant.Mode == ModeADDE || variant.Mode == ModeBYOD
}

// EnrollmentMode is the com.apple.mdm EnrollmentMode value, empty when the
// key must be absent. Apple's rangelist is BYOD and ADDE.
func (variant Variant) enrollmentMode() string {
	switch variant.Mode {
	case ModeADDE:
		return "ADDE"
	case ModeBYOD:
		return "BYOD"
	}
	return ""
}

const (
	capabilityPerUserConnections = "com.apple.mdm.per-user-connections"
	capabilityBootstrapToken     = "com.apple.mdm.bootstraptoken" // #nosec G101 -- Apple ServerCapabilities identifier, not a credential.
	capabilityToken              = "com.apple.mdm.token"          // #nosec G101 -- Apple ServerCapabilities identifier, not a credential.
)

// serverCapabilities is the advertised set for the variant.
//
//   - per-user-connections "must be present when managing Shared iPad or macOS
//     devices" and can never be added or removed by a replacement, so every
//     macOS variant carries it, and so does iOS ADE: Shared iPad arises only
//     from ADE. Other iOS variants, and every Apple TV and Apple Vision
//     variant, have no user channel.
//   - bootstraptoken is macOS 11+ escrow, except BYOD: SetBootstrapToken
//     forbids macOS user enrollment (mdm/checkin/setbootstraptoken.yaml). The
//     iOS 26 bootstrap token is advertised only on the returning ADE profile.
//   - token lets supervised iPhones request pairing tokens. The phone and iPad
//     share one profile family. The service checks hardware on every request.
func (variant Variant) serverCapabilities() []string {
	if variant.Platform == PlatformMacOS {
		if variant.Mode == ModeBYOD {
			return []string{capabilityPerUserConnections}
		}
		return []string{capabilityBootstrapToken, capabilityPerUserConnections}
	}
	if variant.Mode == ModeADE && variant.Platform == PlatformIOS {
		if variant.returnEscrow {
			return []string{capabilityPerUserConnections, capabilityToken, capabilityBootstrapToken}
		}
		return []string{capabilityPerUserConnections, capabilityToken}
	}
	if variant.Mode == ModeOTA && variant.Platform == PlatformIOS {
		return []string{capabilityToken}
	}
	return nil
}

// ValidationOSVersion is the OS version every variant is validated at: the
// pinned Apple schema release and the supported macOS floor.
const ValidationOSVersion = "27.0"

// validationTargets are the generated-table targets the variant must satisfy.
// iOS validates for both hardware families because the schema has one iOS OS.
func (variant Variant) validationTargets() []schema.Target {
	enrollment := "device"
	supervisionKnown, supervised, ade := false, false, false
	switch variant.Mode {
	case ModeBYOD:
		enrollment = "user"
	case ModeADE:
		// ADE is always supervised on iOS 13+ and on macOS.
		enrollment, supervisionKnown, supervised, ade = "supervised", true, true, true
	}
	base := schema.Target{OSVersion: ValidationOSVersion, Channel: "device", Enrollment: enrollment, Scope: "system", SupervisionKnown: supervisionKnown, Supervised: supervised, ADE: ade}
	switch variant.Platform {
	case "watchOS":
		base.OS, base.Platform, base.ModelFamily = "watchOS", "watchos", "Apple Watch"
		base.Enrollment, base.SupervisionKnown, base.Supervised = "supervised", true, true
		return []schema.Target{base}
	case PlatformMacOS:
		base.OS, base.Platform, base.ModelFamily = "macOS", "macos", "Mac"
		return []schema.Target{base}
	case PlatformTVOS:
		base.OS, base.Platform, base.ModelFamily = "tvOS", "tvos", "Apple TV"
		return []schema.Target{base}
	case PlatformVisionOS:
		base.OS, base.Platform, base.ModelFamily = "visionOS", "visionos", "Apple Vision"
		return []schema.Target{base}
	}
	phone, pad := base, base
	phone.OS, phone.Platform, phone.ModelFamily = "iOS", "ios", "iPhone"
	pad.OS, pad.Platform, pad.ModelFamily = "iOS", "ios", "iPad"
	return []schema.Target{phone, pad}
}

// standardPayloadKeys are the four standard payload values plus display text.
// Apple reserves the Payload prefix and the generated key table omits them.
var standardPayloadKeys = []string{"PayloadType", "PayloadVersion", "PayloadIdentifier", "PayloadUUID", "PayloadDisplayName"}

// validateMDMPayload checks one com.apple.mdm payload dictionary against the
// generated key table for every target of the variant, then applies the mode
// matrix value rules the table cannot express.
func validateMDMPayload(variant Variant, entries []plistEntry) error {
	if !variant.valid() {
		return fmt.Errorf("%w: unknown enrolment variant", errInvalidConfig)
	}
	values := make(map[string]plistValue, len(entries))
	paths := make([][]string, 0, len(entries))
	for _, field := range entries {
		if _, duplicate := values[field.key]; duplicate {
			return fmt.Errorf("%w: duplicate com.apple.mdm key %s", errInvalidConfig, field.key)
		}
		values[field.key] = field.value
		if !slices.Contains(standardPayloadKeys, field.key) {
			paths = append(paths, []string{field.key})
		}
	}
	if payloadType := values["PayloadType"].stringValue; payloadType == nil || *payloadType != "com.apple.mdm" {
		return fmt.Errorf("%w: payload is not com.apple.mdm", errInvalidConfig)
	}
	for _, target := range variant.validationTargets() {
		if err := schema.Validate(schema.FamilyProfile, "com.apple.mdm", target); err != nil {
			return fmt.Errorf("%w: %s: %w", errInvalidConfig, variant, err)
		}
		// One key at a time, so a refusal names the key the table refused.
		for _, path := range paths {
			if err := schema.ValidateRawProfileKeys("com.apple.mdm", [][]string{path}, target); err != nil {
				return fmt.Errorf("%w: %s: key %s: %w", errInvalidConfig, variant, path[0], err)
			}
		}
	}
	return validateModeValues(variant, values)
}

func validateModeValues(variant Variant, values map[string]plistValue) error {
	refuse := func(format string, arguments ...any) error {
		return fmt.Errorf("%w: %s: "+format, append([]any{errInvalidConfig, variant}, arguments...)...)
	}
	for _, key := range []string{"IdentityCertificateUUID", "Topic", "ServerURL"} {
		if value, ok := values[key]; !ok || value.stringValue == nil || *value.stringValue == "" {
			return refuse("required key %s is missing", key)
		}
	}
	// "If EnrollmentMode is BYOD ... the AccessRights key can't be present ...
	// If the key is present, the client cancels the enrollment."
	rights, hasRights := values["AccessRights"]
	if variant.Mode == ModeBYOD {
		if hasRights {
			return refuse("AccessRights must be absent")
		}
	} else {
		if !hasRights || rights.integer == nil {
			return refuse("AccessRights is required")
		}
		if err := validAccessRights(*rights.integer); err != nil {
			return refuse("%v", err)
		}
	}
	mode, hasMode := values["EnrollmentMode"]
	if want := variant.enrollmentMode(); want == "" {
		if hasMode {
			return refuse("EnrollmentMode is only for account-driven enrolment")
		}
	} else if !hasMode || mode.stringValue == nil || *mode.stringValue != want {
		return refuse("EnrollmentMode must be %s", want)
	}
	assigned, hasAssigned := values["AssignedManagedAppleID"]
	if variant.accountDriven() {
		if !hasAssigned || assigned.stringValue == nil || *assigned.stringValue == "" {
			return refuse("AssignedManagedAppleID is required for account-driven enrolment")
		}
	} else if hasAssigned {
		return refuse("AssignedManagedAppleID is only for account-driven enrolment")
	}
	if app, ok := values["RequiredAppIDForMDM"]; ok {
		// "Only account-driven enrollments support this property."
		if !variant.accountDriven() {
			return refuse("RequiredAppIDForMDM is only for account-driven enrolment")
		}
		if app.integer == nil || *app.integer < 1 {
			return refuse("RequiredAppIDForMDM must be a positive App Store ID")
		}
	}
	capabilities, err := capabilityStrings(values["ServerCapabilities"])
	if err != nil {
		return refuse("%v", err)
	}
	if !slices.Equal(capabilities, variant.serverCapabilities()) {
		return refuse("ServerCapabilities %v, want %v", capabilities, variant.serverCapabilities())
	}
	return nil
}

// validAccessRights applies Apple's AccessRights content rules: nonzero, a
// subset of the 13 documented bits, 1 with 2, and 64 with 128.
func validAccessRights(rights int) error {
	if rights < 1 || rights > AccessRights {
		return fmt.Errorf("AccessRights %d is outside 1..%d", rights, AccessRights)
	}
	if rights&2 != 0 && rights&1 == 0 {
		return fmt.Errorf("AccessRights %d sets 2 without 1", rights)
	}
	if rights&128 != 0 && rights&64 == 0 {
		return fmt.Errorf("AccessRights %d sets 128 without 64", rights)
	}
	return nil
}

func capabilityStrings(value plistValue) ([]string, error) {
	if value.stringValue != nil || value.integer != nil || value.boolean != nil || value.dictionary != nil {
		return nil, fmt.Errorf("ServerCapabilities must be an array")
	}
	result := make([]string, 0, len(value.array))
	for _, item := range value.array {
		if item.stringValue == nil {
			return nil, fmt.Errorf("ServerCapabilities items must be strings")
		}
		capability := *item.stringValue
		if !slices.Contains([]string{capabilityPerUserConnections, capabilityBootstrapToken, capabilityToken}, capability) {
			return nil, fmt.Errorf("ServerCapabilities item %q is outside Apple's rangelist", capability)
		}
		if slices.Contains(result, capability) {
			return nil, fmt.Errorf("ServerCapabilities item %q is repeated", capability)
		}
		result = append(result, capability)
	}
	if len(result) == 0 {
		return nil, nil
	}
	return result, nil
}
