// Package schema contains generated Apple MDM protocol types and support rules.
package schema

import (
	"cmp"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
)

// Typed supervision refusals distinguish missing evidence from a known false
// supervision fact without requiring callers to inspect validation diagnostics.
var (
	ErrKnownSupervisionRequired = errors.New("requires known supervision")
	ErrSupervisionRequired      = errors.New("requires supervision")
)

// Typed availability refusals let a caller name why one generated item is not
// legal for a target without parsing the diagnostic. ErrUnavailableOnPlatform
// means Apple does not support the item on the target's OS or hardware family.
// ErrRemovedAtOS means the item was removed at or before the target's OS
// version. ErrUnknownKey means a raw profile key matches no generated item
// of its payload.
var (
	ErrUnavailableOnPlatform = errors.New("unavailable on platform")
	ErrRemovedAtOS           = errors.New("removed at OS version")
	ErrUnknownKey            = errors.New("unknown key")
)

// typedRefusal is a refusal whose text is fixed and whose reason is matchable
// with errors.Is, so the wording callers already assert on does not change.
type typedRefusal struct {
	kind error
	text string
}

func (e *typedRefusal) Error() string        { return e.text }
func (e *typedRefusal) Is(target error) bool { return target == e.kind }

func refusal(kind error, format string, args ...any) error {
	return &typedRefusal{kind: kind, text: fmt.Sprintf(format, args...)}
}

// Payload is the common wire shape for generated protocol payload types.
type Payload map[string]any

func ptr(value bool) *bool { return &value }

// Family identifies an upstream schema family.
type Family string

const (
	FamilyCommand     Family = "command"
	FamilyCheckIn     Family = "checkin"
	FamilyProfile     Family = "profile"
	FamilyDeclaration Family = "declaration"
	FamilyStatusItem  Family = "status-item"
	FamilyError       Family = "error"
)

// Target identifies the device context for pre-send validation.
type Target struct {
	OS               string
	OSVersion        string
	BuildVersion     string `json:"-"`
	Channel          string
	Enrollment       string
	Scope            string
	Platform         string `json:"-"`
	ModelFamily      string `json:"-"`
	SupervisionKnown bool   `json:"-"`
	Supervised       bool   `json:"-"`
	ADE              bool   `json:"-"`
	SharedIPad       bool   `json:"-"`
}

// Support is one platform's upstream legality metadata.
type Support struct {
	OS                 string
	Introduced         string
	Deprecated         string
	Removed            string
	DeviceChannel      *bool
	UserChannel        *bool
	UserEnrollmentMode string
	AllowedEnrollments []string
	AllowedScopes      []string
	AccessRight        string
	// Pointers preserve absent metadata and explicit false key overrides.
	Supervised              *bool
	RequiresADE             *bool
	SharedIPadMode          string
	SharedIPadDeviceChannel *bool
	SharedIPadUserChannel   *bool
	// nil inherits ordinary scopes; an explicit empty list allows no scopes.
	SharedIPadAllowedScopes []string
	// Multiple is Apple's statement that several copies of a payload can be
	// installed on this OS. Only payload roots carry it; nil means unstated.
	Multiple *bool `json:",omitempty"`
}

// ErrUserEnrollmentForbidden marks a refusal derived from the generated Apple
// schema's User Enrollment availability (the userenrollment mode and the
// enrollment-type list). It wraps the metadata that produced it, so the
// message is Apple's reason rather than a local policy.
var ErrUserEnrollmentForbidden = errors.New("not available for User Enrollment")

var (
	// ErrAccessRightUnmapped means the generated command metadata names a right
	// for which the generated Apple bit table has no entry.
	ErrAccessRightUnmapped = errors.New("MDM access right is unmapped")
	// ErrAccessRightInsufficient means the issued profile mask does not include
	// the bit required by the command.
	ErrAccessRightInsufficient = errors.New("MDM access-right mask is insufficient")
)

var accessRightBits = func() map[string]int64 {
	bits := make(map[string]int64, len(AppleAccessRightBits)+2)
	for right, bit := range AppleAccessRightBits {
		bits[right] = bit
	}
	for alias, canonical := range map[string]string{
		"DeviceLockAndRemovePasscode": "AllowPasscodeRemovalAndLock",
		"QueryInstalledApps":          "AllowQueryApplications",
	} {
		bit, ok := bits[canonical]
		if !ok || bit <= 0 {
			panic(fmt.Sprintf("generated Apple access-right table is missing %s for alias %s", canonical, alias))
		}
		bits[alias] = bit
	}
	return bits
}()

// RequiredAccessRight returns the generated command-level MDM profile right
// that applies to a legal target. Empty means Apple's schema marks the command
// as None or Special Case and it cannot be inferred from an AccessRights bit.
func RequiredAccessRight(name string, target Target) (string, error) {
	if err := Validate(FamilyCommand, name, target); err != nil {
		return "", err
	}
	for _, item := range Items {
		if item.Family != FamilyCommand || item.Name != name || item.Path != "" {
			continue
		}
		for _, support := range item.Support {
			if support.OS == target.OS {
				switch support.AccessRight {
				case "", "None", "n/a", "Special Case":
					return "", nil
				default:
					if _, ok := accessRightBits[support.AccessRight]; !ok {
						return "", fmt.Errorf("%w: %s", ErrAccessRightUnmapped, support.AccessRight)
					}
					return support.AccessRight, nil
				}
			}
		}
	}
	return "", fmt.Errorf("mdm schema item %s has no command support", name)
}

// CheckAccessRight evaluates the server-issued MDM profile bitmask and keeps
// an unmapped schema name distinguishable from a mask that lacks a known bit.
func CheckAccessRight(mask int64, right string) error {
	if right == "" {
		return nil
	}
	bit, ok := accessRightBits[right]
	if !ok {
		return fmt.Errorf("%w: %s", ErrAccessRightUnmapped, right)
	}
	if mask < 0 || mask&bit != bit {
		return fmt.Errorf("%w: %s (mask %d, requires %d)", ErrAccessRightInsufficient, right, mask, bit)
	}
	return nil
}

// AllowsAccessRight preserves the boolean access-check API for callers that
// only need an allow/deny answer. Callers that need to diagnose a refusal
// should use CheckAccessRight.
func AllowsAccessRight(mask int64, right string) bool {
	return CheckAccessRight(mask, right) == nil
}

// Item is generated from one payload or payload key.
type Item struct {
	Family Family
	Name   string
	// Schema is the canonical Apple schema file stem, not the wire payload type.
	Schema string
	// Path is the dotted display form of the key path. It is ambiguous when a
	// wire key itself contains a dot: use Segments to compare paths.
	Path string
	// Segments is Path as true wire-key segments, empty for a payload root. A
	// profile, command, check-in or declaration key is one segment even when it
	// holds dots (com.apple.EnergySaver.desktop.ACPower). A status item's dotted
	// name is several segments, because Apple nests it on the wire
	// (device.identifier.serial-number is device, identifier, serial-number).
	// The leading "response" segment of a command response key is synthetic,
	// not a wire key. Placeholder segments are schema names, not wire keys:
	// an array element's name (status_value, QueriesItem) and ANY for a
	// free-form key.
	Segments []string
	Support  []Support
}

type itemKey struct {
	family     Family
	name, path string
}

// itemIndex is Items by family, wire name and path, in Items order.
type itemIndex struct {
	first *Item
	count int
	items map[itemKey][]*Item
}

var builtItemIndex atomic.Pointer[itemIndex]

// itemsAt returns every generated item at one path of one payload. The index is
// built once for the generated table, and again for another table: a test that
// replaces Items is answered from its own.
func itemsAt(family Family, name, path string) []*Item {
	table := Items
	if len(table) == 0 {
		return nil
	}
	index := builtItemIndex.Load()
	if index == nil || index.first != &table[0] || index.count != len(table) {
		index = &itemIndex{first: &table[0], count: len(table), items: make(map[itemKey][]*Item, len(table))}
		for position := range table {
			item := &table[position]
			key := itemKey{item.Family, item.Name, item.Path}
			index.items[key] = append(index.items[key], item)
		}
		builtItemIndex.Store(index)
	}
	return index.items[itemKey{family, name, path}]
}

// ProfilePayloadUnavailableOnOS reports whether Apple excludes a known
// profile payload from an OS altogether. A variant available on the OS keeps
// the payload in scope; version, key and enrolment checks still happen later.
// Unknown payloads remain in scope for the full validator to report.
func ProfilePayloadUnavailableOnOS(payload, os string) bool {
	variants := itemsAt(FamilyProfile, payload, "")
	for _, variant := range variants {
		for _, support := range variant.Support {
			if support.OS == os && support.Introduced != "n/a" {
				return false
			}
		}
	}
	return len(variants) > 0
}

// Validate answers whether an entire generated payload may be sent to target.
func Validate(family Family, name string, target Target) error {
	return ValidateKey(family, name, "", target)
}

// ValidateKey answers whether one generated payload key may be sent to target.
// An optional canonical Apple schema file stem selects exactly one variant of
// the family and wire payload type. Without it all matching variants must agree
// on the target's support verdict; no first-match or union of variants is used.
func ValidateKey(family Family, name, path string, target Target, schema ...string) error {
	if len(schema) > 1 || len(schema) == 1 && schema[0] == "" {
		return fmt.Errorf("mdm schema selector requires exactly one nonempty canonical schema")
	}
	if err := validateTarget(target); err != nil {
		return err
	}
	items := itemsAt(family, name, path)
	var verdict error
	found := false
	for _, item := range items {
		if len(schema) == 1 && item.Schema != schema[0] {
			continue
		}
		current := item.validate(target)
		if found && (current == nil) != (verdict == nil) {
			return fmt.Errorf("mdm schema item %s/%s/%s is ambiguous; select a canonical schema", family, name, path)
		}
		if !found {
			verdict = current
		}
		found = true
	}
	if found {
		return verdict
	}
	if len(schema) == 0 {
		return fmt.Errorf("mdm schema item %s/%s/%s is unknown", family, name, path)
	}
	return fmt.Errorf("mdm schema item %s/%s/%s is unknown for schema selector %q", family, name, path, schema[0])
}

// ValidateDeclarationKey answers whether one top-level payload key of a
// declaration may be sent to target. Where Apple's schema describes the top
// level as free-form (a root ANY key, as in management.properties), any key it
// does not name is judged by that wildcard. Every other unnamed key is unknown.
func ValidateDeclarationKey(name, key string, target Target) error {
	if key == "" {
		return fmt.Errorf("mdm schema item %s/%s has an empty key", FamilyDeclaration, name)
	}
	if FreeFormDeclarationKey(name, key) {
		key = anyKey
	}
	return ValidateKey(FamilyDeclaration, name, key, target)
}

// FreeFormDeclarationKey reports whether a top-level key of a declaration is the
// administrator's own: Apple's schema leaves the top level free-form and gives
// the key no meaning, whatever it means in another declaration.
func FreeFormDeclarationKey(name, key string) bool {
	return len(itemsAt(FamilyDeclaration, name, key)) == 0 && len(itemsAt(FamilyDeclaration, name, anyKey)) > 0
}

// anyKey is the generated path segment of Apple's free-form key.
const anyKey = "ANY"

// validateTarget rejects malformed tuples before optional support rules can
// treat an unknown value as an unrestricted case.
// ValidateTarget checks target completeness and cross-axis consistency.
func ValidateTarget(target Target) error { return validateTarget(target) }

func validateTarget(target Target) error {
	// Legacy in-memory constructors may omit both discriminator fields; persisted
	// readers never invent them. A supplied discriminator must be a complete pair.
	if target.Platform != "" || target.ModelFamily != "" {
		valid := target.Platform == "macos" && target.OS == "macOS" && target.ModelFamily == "Mac" ||
			target.Platform == "ios" && target.OS == "iOS" && (target.ModelFamily == "iPhone" || target.ModelFamily == "iPad") ||
			target.Platform == "tvos" && target.OS == "tvOS" && target.ModelFamily == "Apple TV" ||
			target.Platform == "watchos" && target.OS == "watchOS" && target.ModelFamily == "Apple Watch" ||
			target.Platform == "visionos" && target.OS == "visionOS" && target.ModelFamily == "Apple Vision"
		if !valid {
			return fmt.Errorf("contradictory MDM target platform/model family")
		}
	}
	if target.SharedIPad && (target.Platform != "ios" || target.ModelFamily != "iPad") {
		return fmt.Errorf("contradictory Shared iPad target")
	}
	if target.Supervised && !target.SupervisionKnown {
		return fmt.Errorf("unknown MDM target supervision")
	}
	if target.OS == "" || !contains([]string{"device", "user"}, target.Channel) ||
		!contains([]string{"device", "user", "supervised", "local"}, target.Enrollment) ||
		!contains([]string{"system", "user"}, target.Scope) {
		return fmt.Errorf("invalid MDM validation target")
	}
	return validateOSVersion(target.OSVersion)
}

// Apple27_3OrLater checks the release version only. Platform, enrolment and
// scope remain properties of the particular setting.
func Apple27_3OrLater(target Target) bool {
	return validateOSVersion(target.OSVersion) == nil && compareVersion(target.OSVersion, "27.3") >= 0
}

func validateOSVersion(version string) error {
	for _, part := range strings.Split(version, ".") {
		if part == "" || strings.IndexFunc(part, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
			return fmt.Errorf("invalid MDM target OS version")
		}
		if _, err := strconv.ParseUint(part, 10, 32); err != nil {
			return fmt.Errorf("invalid MDM target OS version")
		}
	}
	return nil
}

func (item Item) validate(target Target) error {
	for _, support := range item.Support {
		if support.OS != target.OS {
			continue
		}
		if support.Introduced == "n/a" {
			return refusal(ErrUnavailableOnPlatform, "%s is unavailable on %s", item.Name, target.OS)
		}
		// User Enrollment availability is Apple's reason for a BYOD target, so it
		// is reported before version, supervision or ADE requirements.
		if err := userEnrollmentRefusal(item.Name, support, target); err != nil {
			return err
		}
		if support.Introduced != "" && compareVersion(target.OSVersion, support.Introduced) < 0 {
			return fmt.Errorf("%s requires %s %s or later", item.Name, target.OS, support.Introduced)
		}
		if support.Removed != "" && support.Removed != "n/a" && compareVersion(target.OSVersion, support.Removed) >= 0 {
			return refusal(ErrRemovedAtOS, "%s is removed on %s %s", item.Name, target.OS, target.OSVersion)
		}
		if support.Supervised != nil && *support.Supervised {
			if !target.SupervisionKnown {
				return fmt.Errorf("%s: %w", item.Name, ErrKnownSupervisionRequired)
			}
			if !target.Supervised {
				return fmt.Errorf("%s: %w", item.Name, ErrSupervisionRequired)
			}
		}
		if support.RequiresADE != nil && *support.RequiresADE && !target.ADE {
			return fmt.Errorf("%s requires Automated Device Enrollment (ADE)", item.Name)
		}
		if support.SharedIPadMode == "required" && !target.SharedIPad {
			return fmt.Errorf("%s requires Shared iPad", item.Name)
		}
		if target.SharedIPad && support.SharedIPadMode == "forbidden" {
			return fmt.Errorf("%s forbids Shared iPad", item.Name)
		}
		// Shared iPad channel and scope metadata specializes the ordinary rules,
		// rather than intersecting them (DDM can add the user scope).
		deviceChannel, userChannel := support.DeviceChannel, support.UserChannel
		if target.SharedIPad {
			if support.SharedIPadDeviceChannel != nil {
				deviceChannel = support.SharedIPadDeviceChannel
			}
			if support.SharedIPadUserChannel != nil {
				userChannel = support.SharedIPadUserChannel
			}
			// Apple added the Shared iPad device channel to both SSO variants in 27.3.
			if item.Name == "com.apple.extensiblesso" && !Apple27_3OrLater(target) {
				deviceChannel = ptr(false)
			}
			if target.Channel == "device" && deviceChannel != nil && !*deviceChannel {
				return fmt.Errorf("%s is unavailable on the Shared iPad device channel", item.Name)
			}
			if target.Channel == "user" && userChannel != nil && !*userChannel {
				return fmt.Errorf("%s is unavailable on the Shared iPad user channel", item.Name)
			}
		}
		if target.Channel == "device" && deviceChannel != nil && !*deviceChannel {
			return fmt.Errorf("%s is unavailable on the device channel", item.Name)
		}
		if target.Channel == "user" && userChannel != nil && !*userChannel {
			return fmt.Errorf("%s is unavailable on the user channel", item.Name)
		}
		if support.UserEnrollmentMode == "required" && target.Enrollment != "user" {
			return fmt.Errorf("%s requires user enrolment", item.Name)
		}
		if len(support.AllowedEnrollments) > 0 && !contains(support.AllowedEnrollments, target.Enrollment) {
			// Only the ordinary device enrollment axis can be refused for
			// supervision here. User/local enrollment and other restrictions
			// retain their own diagnostics. Never infer supervision from ADE.
			if target.Enrollment == "device" && contains(support.AllowedEnrollments, "supervised") && !contains(support.AllowedEnrollments, "user") {
				// Check the remaining eligibility axes before assigning this
				// specific cause; supervision cannot cure an invalid scope.
				eligible := target
				eligible.Enrollment, eligible.SupervisionKnown, eligible.Supervised = "supervised", true, true
				if err := item.validate(eligible); err != nil {
					return err
				}
				if !target.SupervisionKnown {
					return fmt.Errorf("%s: %w", item.Name, ErrKnownSupervisionRequired)
				}
				if !target.Supervised {
					return fmt.Errorf("%s: %w", item.Name, ErrSupervisionRequired)
				}
			}
			return fmt.Errorf("%s is unavailable for %s enrolment", item.Name, target.Enrollment)
		}
		if target.SharedIPad && support.SharedIPadAllowedScopes != nil {
			// The Siri declaration gained system scope in 27.3. Individual
			// keys can still restrict Shared iPad to user scope.
			if !contains(support.SharedIPadAllowedScopes, target.Scope) ||
				(item.Name == "com.apple.configuration.siri.settings" && target.Scope == "system" && !Apple27_3OrLater(target)) {
				return fmt.Errorf("%s is unavailable in the Shared iPad %s scope", item.Name, target.Scope)
			}
		} else if len(support.AllowedScopes) > 0 && !contains(support.AllowedScopes, target.Scope) {
			return fmt.Errorf("%s is unavailable in the %s scope", item.Name, target.Scope)
		}
		// Apple's watch.enrollment schema describes a supervised pairing iPhone.
		// Its iOS support entry does not distinguish an iPhone from an iPad.
		if item.Family == FamilyDeclaration && item.Name == "com.apple.configuration.watch.enrollment" && target.ModelFamily != "iPhone" {
			return refusal(ErrUnavailableOnPlatform, "%s requires a pairing iPhone", item.Name)
		}
		return nil
	}
	return refusal(ErrUnavailableOnPlatform, "%s is unavailable on %s", item.Name, target.OS)
}

// userEnrollmentRefusal applies the generated User Enrollment metadata for one
// platform's support entry. It only ever refuses a User Enrollment target
// (Enrollment "user", which the canonical view derives from the
// user-enrollment and user-enrollment-device enrolment types).
func userEnrollmentRefusal(name string, support Support, target Target) error {
	if target.Enrollment != "user" {
		return nil
	}
	switch {
	case support.UserEnrollmentMode == "forbidden":
		return fmt.Errorf("%s: %w: Apple's schema marks it forbidden for User Enrollment", name, ErrUserEnrollmentForbidden)
	case len(support.AllowedEnrollments) > 0 && !contains(support.AllowedEnrollments, "user"):
		return fmt.Errorf("%s: %w: Apple's schema allows it only for %s enrolment", name, ErrUserEnrollmentForbidden, strings.Join(support.AllowedEnrollments, ", "))
	}
	return nil
}

func (item Item) userEnrollmentRefusal(target Target) error {
	for _, support := range item.Support {
		if support.OS == target.OS && support.Introduced != "n/a" {
			return userEnrollmentRefusal(item.Name, support, target)
		}
	}
	return nil
}

// IsProfileEnvelopeKey reports the configuration-profile payload envelope keys,
// which are not payload settings. Apple's schema does not list PayloadEnabled,
// but vendor profiles carry it in the envelope; an upload may only set it true.
func IsProfileEnvelopeKey(key string) bool {
	switch key {
	case "PayloadType", "PayloadVersion", "PayloadIdentifier", "PayloadUUID", "PayloadDisplayName", "PayloadDescription", "PayloadOrganization", "PayloadRemovalDisallowed", "PayloadScope", "PayloadEnabled":
		return true
	default:
		return false
	}
}

func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func compareVersion(left, right string) int {
	leftParts, rightParts := strings.Split(left, "."), strings.Split(right, ".")
	for index := 0; index < max(len(leftParts), len(rightParts)); index++ {
		leftPart, rightPart := 0, 0
		if index < len(leftParts) {
			leftPart, _ = strconv.Atoi(leftParts[index])
		}
		if index < len(rightParts) {
			rightPart, _ = strconv.Atoi(rightParts[index])
		}
		if result := cmp.Compare(leftPart, rightPart); result != 0 {
			return result
		}
	}
	return 0
}
