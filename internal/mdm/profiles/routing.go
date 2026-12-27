package profiles

import (
	"crypto/sha256"
	"errors"
	"strconv"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// RouteReason is the durable, operator-visible classification of the locked
// route inputs. It intentionally has no caller-controlled value.
type RouteReason string

const (
	RouteImperativeCommandOwned               RouteReason = "imperative_command_owned"
	RouteImperativeBelowProductFloor          RouteReason = "imperative_below_product_floor"
	RouteImperativeCapabilityUnavailable      RouteReason = "imperative_capability_unavailable"
	RouteImperativeGeneratedTargetUnavailable RouteReason = "imperative_generated_target_unavailable"
	RouteDeclarativeProfileHostUnavailable    RouteReason = "declarative_profile_host_unavailable"
	RouteDeclarativeEligible                  RouteReason = "declarative_eligible"
)

var ErrProfileHostUnavailable = errors.New("declarative profile host is unavailable")

type Route string

const (
	RouteImperative  Route = "imperative"
	RouteDeclarative Route = "declarative"
)

// RouteInputs are captured while the assignment transaction holds the target
// and enrolment locks. ProfileHostReady is a commissioned readiness result,
// never a URL supplied by the caller. Templated is true when the profile carries
// template variable markers that must expand per target at delivery time.
type RouteInputs struct {
	VisibleName             string
	Target                  schema.Target
	DDMEnabled              bool
	DeclarativeRouteEnabled bool
	Capabilities            declarative.ClientCapabilities
	ProfileHostReady        bool
	Templated               bool
	// ImperativeOnly keeps a rollout-owned profile on InstallProfile: the
	// delivery gates accept only an acknowledged command as proof it applied.
	ImperativeOnly bool
	// A Mac cannot adopt a changed command-installed profile as a declaration.
	// Replace it in place with InstallProfile, without a gap in permissions.
	commandOwnedLayer bool
}

type RouteDecision struct {
	Route       Route
	Reason      RouteReason
	Persistable bool
}

// selectForProfile completes the locked assignment inputs before selecting
// a route. Keep the template flag for the digest recorded with the decision.
func (input *RouteInputs) selectForProfile(raw []byte) (RouteDecision, error) {
	input.Templated = configvariable.HasXMLMarker(raw)
	return SelectRoute(*input)
}

// SelectRoute applies the product floor independently from Apple's generated
// declaration support and the device's current advertised capability.
func SelectRoute(input RouteInputs) (RouteDecision, error) {
	decision, err := selectProfileRoute(input)
	if input.VisibleName != "" && decision.Route == RouteImperative {
		return RouteDecision{}, ErrInvalidDelivery
	}
	return decision, err
}

func (input RouteInputs) configurationType() string {
	if input.VisibleName != "" {
		return "com.apple.configuration.legacy.interactive"
	}
	return "com.apple.configuration.legacy"
}

func (input RouteInputs) profileAsset() bool {
	return input.Capabilities.Permits("asset", "com.apple.asset.data") && schema.Validate(schema.FamilyDeclaration, "com.apple.asset.data", input.Target) == nil && schema.ValidateDeclarationKey(input.configurationType(), "ProfileAssetReference", input.Target) == nil
}

func selectProfileRoute(input RouteInputs) (RouteDecision, error) {
	if input.commandOwnedLayer {
		return RouteDecision{Route: RouteImperative, Reason: RouteImperativeCommandOwned, Persistable: true}, nil
	}
	if !input.DeclarativeRouteEnabled || input.Templated || input.ImperativeOnly {
		return RouteDecision{Route: RouteImperative, Reason: RouteImperativeCapabilityUnavailable, Persistable: true}, nil
	}
	if input.Target.Channel != "device" || !input.DDMEnabled {
		return RouteDecision{Route: RouteImperative, Reason: RouteImperativeCapabilityUnavailable, Persistable: true}, nil
	}
	if !atProductFloor(input.Target) {
		return RouteDecision{Route: RouteImperative, Reason: RouteImperativeBelowProductFloor, Persistable: true}, nil
	}
	if err := schema.Validate(schema.FamilyDeclaration, input.configurationType(), input.Target); err != nil {
		return RouteDecision{Route: RouteImperative, Reason: RouteImperativeGeneratedTargetUnavailable, Persistable: true}, nil
	}
	if err := schema.Validate(schema.FamilyDeclaration, "com.apple.activation.simple", input.Target); err != nil {
		return RouteDecision{Route: RouteImperative, Reason: RouteImperativeGeneratedTargetUnavailable, Persistable: true}, nil
	}
	if !input.Capabilities.Permits("configuration", input.configurationType()) || !input.Capabilities.Permits("activation", "com.apple.activation.simple") {
		return RouteDecision{Route: RouteImperative, Reason: RouteImperativeCapabilityUnavailable, Persistable: true}, nil
	}
	if !input.ProfileHostReady {
		return RouteDecision{Reason: RouteDeclarativeProfileHostUnavailable, Persistable: false}, nil
	}
	return RouteDecision{Route: RouteDeclarative, Reason: RouteDeclarativeEligible, Persistable: true}, nil
}

// RouteInputDigest binds the lock-derived target, policy floor result, DDM
// status and current capability/host predicates. It is deliberately not a
// serialization of a browser request.
func RouteInputDigest(input RouteInputs, decision RouteDecision) [sha256.Size]byte {
	values := []string{input.Target.OS, input.Target.OSVersion, input.Target.Channel, input.Target.Enrollment, input.Target.Scope,
		input.Target.Platform, input.Target.ModelFamily, strconv.FormatBool(input.Target.SupervisionKnown), strconv.FormatBool(input.Target.Supervised), strconv.FormatBool(input.Target.ADE), strconv.FormatBool(input.Target.SharedIPad),
		strconv.FormatBool(input.DDMEnabled), strconv.FormatBool(input.DeclarativeRouteEnabled), strconv.FormatBool(input.ProfileHostReady), strconv.FormatBool(input.Capabilities.Permits("configuration", input.configurationType())), strconv.FormatBool(input.Capabilities.Permits("activation", "com.apple.activation.simple")), string(decision.Reason), strconv.FormatBool(atProductFloor(input.Target))}
	if input.VisibleName != "" {
		values = append(values, "interactive", input.VisibleName)
	}
	if input.profileAsset() {
		values = append(values, "asset")
	}
	if input.Templated {
		values = append(values, "templated")
	}
	if input.ImperativeOnly {
		values = append(values, "patcher")
	}
	return sha256.Sum256([]byte("brewmdm.profile-route.v2\x00" + strings.Join(values, "\x00")))
}

// atProductFloor is the per-platform product floor for the declarative profile
// route: macOS 15, and iOS or iPadOS 15, where the legacy configuration and its
// activation first exist. Below it, and for any other platform, profiles are
// delivered imperatively with InstallProfile.
func atProductFloor(target schema.Target) bool {
	const floor = 15
	if target.OS != "macOS" && target.OS != "iOS" {
		return false
	}
	parts := strings.Split(target.OSVersion, ".")
	if len(parts) == 0 || parts[0] == "" {
		return false
	}
	major, err := strconv.ParseUint(parts[0], 10, 32)
	return err == nil && major >= floor
}
