// Package appsbooks owns device-licensed app assignment and delivery routing.
// Assignment completion is licence evidence, never observed installation.
package appsbooks

import (
	"errors"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

var ErrUnavailable = errors.New("application delivery unavailable")

type DeliveryKind string

const (
	ManagedApp DeliveryKind = "app"
	Package    DeliveryKind = "package"
)

type Route string

const (
	InstallApplication           Route = "InstallApplication"
	InstallEnterpriseApplication Route = "InstallEnterpriseApplication"
	AppDeclaration               Route = "com.apple.configuration.app.managed"
	PackageDeclaration           Route = "com.apple.configuration.package"
)

// Platform availability: https://developer.apple.com/documentation/devicemanagement/appmanaged
// SelectRoute requires the caller's current target/capability evidence. Ownership
// is the sticky result of ConfirmOwnershipTx, never a command acknowledgement.
// An owned app cannot fall back when capabilities disappear or DDM is disabled.
func SelectRoute(target schema.Target, kind DeliveryKind, ddmEnabled, supportsConfiguration, supportsActivation, owned bool) (Route, error) {
	if kind != ManagedApp && kind != Package {
		return "", ErrUnavailable
	}
	declaration, imperative := AppDeclaration, InstallApplication
	if kind == Package {
		declaration, imperative = PackageDeclaration, InstallEnterpriseApplication
	}
	if schema.ValidateTarget(target) != nil {
		return "", ErrUnavailable
	}
	if target.OS != "iOS" && target.OS != "macOS" {
		return "", ErrUnavailable
	}
	if kind == Package && target.OS != "macOS" {
		return "", ErrUnavailable
	}
	if ddmEnabled && supportsConfiguration && supportsActivation && schema.Validate(schema.FamilyDeclaration, string(declaration), target) == nil {
		return declaration, nil
	}
	if owned {
		return "", ErrUnavailable
	}
	if schema.Validate(schema.FamilyCommand, string(imperative), target) != nil {
		return "", ErrUnavailable
	}
	return imperative, nil
}
