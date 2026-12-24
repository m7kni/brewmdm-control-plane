package schema

import (
	"errors"
	"slices"
)

// ValidateSupport answers whether one generated support list admits target. It
// applies the same rules as ValidateKey (introduction and removal, channel,
// enrolment, scope, supervision, ADE and Shared iPad) to a list the caller
// already holds, such as one nested builder field, whose generated support has
// its ancestors' rules merged in. name starts the refusal text.
func ValidateSupport(name string, support []BuilderSupport, target Target) error {
	if err := validateTarget(target); err != nil {
		return err
	}
	item := Item{Name: name}
	for _, row := range support {
		if row.OS == target.OS {
			item.Support = append(item.Support, row.support())
		}
	}
	return item.validate(target)
}

func (row BuilderSupport) support() Support {
	rule := Support{
		OS: row.OS, Introduced: row.Introduced, Deprecated: row.Deprecated, Removed: row.Removed,
		DeviceChannel: row.DeviceChannel, UserChannel: row.UserChannel,
		UserEnrollmentMode: row.UserEnrollmentMode,
		AllowedEnrollments: row.AllowedEnrollments, AllowedScopes: row.AllowedScopes,
		Supervised: row.Supervised, RequiresADE: row.RequiresADE,
		SharedIPadMode: row.SharedIPadMode, SharedIPadDeviceChannel: row.SharedIPadDeviceChannel, SharedIPadUserChannel: row.SharedIPadUserChannel,
	}
	if row.SharedIPadAllowedScopes != nil {
		// An explicit empty list allows no scope; it is not an absent one.
		rule.SharedIPadAllowedScopes = append([]string{}, (*row.SharedIPadAllowedScopes)...)
	}
	return rule
}

// managedAppDeclaration is the declaration that carries an app offer. Apple
// shows an Optional offer only through it, so its introduction on iOS and iPadOS
// is the floor for Optional apps.
const managedAppDeclaration = "com.apple.configuration.app.managed"

// OptionalAppsMinimumVersion is the first iOS and iPadOS release that can show
// an Optional app offer, read from Apple's generated support for the app.managed
// declaration. It is the only copy of the number: callers compare against it and
// never repeat it. It is empty if the catalogue does not carry the declaration.
func OptionalAppsMinimumVersion() string {
	for _, item := range itemsAt(FamilyDeclaration, managedAppDeclaration, "") {
		for _, support := range item.Support {
			if support.OS == "iOS" && support.Introduced != "n/a" {
				return support.Introduced
			}
		}
	}
	return ""
}

// BelowOptionalAppsMinimum reports whether osVersion is a known iOS or iPadOS
// release older than OptionalAppsMinimumVersion. A version that is not known
// yet (empty or malformed) is never below it: those targets are refused by the
// ordinary target validation, as for any other version-gated declaration.
func BelowOptionalAppsMinimum(osVersion string) bool {
	floor := OptionalAppsMinimumVersion()
	return floor != "" && validateOSVersion(osVersion) == nil && compareVersion(osVersion, floor) < 0
}

type declarationChoice struct{ payloadType, path, value string }

// choiceIntroductions holds the choices Apple added to a declaration key after
// the key itself. Apple's schema format lists a key's choices (rangelist)
// without a support rule for each one, so the generated catalogue cannot carry
// these floors. A row is evidenced by Apple's device-management release
// history: the first release whose rangelist holds the value. The other axes
// are the key's own.
var choiceIntroductions = map[declarationChoice]map[string]string{
	{"com.apple.configuration.account.exchange", "EnabledProtocolTypes.EnabledProtocolTypesItem", "Graph"}: {"iOS": "27.3", "macOS": "27.3", "visionOS": "27.3"},
	{"com.apple.configuration.management.test", "ReturnStatus", "Unlocked"}:                                {"iOS": "15.4"},
}

// ValidateDeclarationChoice answers whether one value of a declaration key with
// a closed list of choices may be sent to target. A value outside the list is
// not supported on any target. Neither refusal repeats the value.
func ValidateDeclarationChoice(payloadType string, field BuilderField, value string, target Target) error {
	if len(field.Range) == 0 {
		return nil
	}
	if !slices.Contains(field.Range, value) {
		return errors.New("the choice is not in Apple's schema")
	}
	floors, versioned := choiceIntroductions[declarationChoice{payloadType, field.Path, value}]
	if !versioned {
		return nil
	}
	support := make([]BuilderSupport, 0, len(field.Support))
	for _, row := range field.Support {
		if floor, ok := floors[row.OS]; ok && row.Introduced != "n/a" && compareVersion(floor, row.Introduced) > 0 {
			row.Introduced = floor
		}
		support = append(support, row)
	}
	return ValidateSupport("the choice", support, target)
}
