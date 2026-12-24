package enrol

import (
	"errors"
	"fmt"
	"slices"

	"github.com/micromdm/plist"
)

// ErrReplacementRefused means a replacement enrolment profile changes
// something Apple's com.apple.mdm schema says the device rejects on update.
var ErrReplacementRefused = errors.New("MDM enrolment profile replacement refused")

type replacementProfile struct {
	PayloadIdentifier string                  `plist:"PayloadIdentifier"`
	PayloadContent    []replacementSubpayload `plist:"PayloadContent"`
}

type replacementSubpayload struct {
	PayloadType                    string   `plist:"PayloadType"`
	Topic                          *string  `plist:"Topic"`
	ServerURL                      *string  `plist:"ServerURL"`
	CheckInURL                     *string  `plist:"CheckInURL"`
	AccessRights                   *int     `plist:"AccessRights"`
	EnrollmentMode                 *string  `plist:"EnrollmentMode"`
	AssignedManagedAppleID         *string  `plist:"AssignedManagedAppleID"`
	RequiredAppIDForMDM            *int     `plist:"RequiredAppIDForMDM"`
	PinningRevocationCheckRequired *bool    `plist:"PinningRevocationCheckRequired"`
	ServerCapabilities             []string `plist:"ServerCapabilities"`
}

// CheckReplacement compares the unsigned plist of an installed enrolment
// profile with a replacement carrying the same PayloadIdentifier, and refuses
// every update the pinned com.apple.mdm schema documents as rejected:
//
//   - Topic, ServerURL, CheckInURL, AssignedManagedAppleID, EnrollmentMode and
//     RequiredAppIDForMDM "must not change";
//   - "the addition of any access right is an error";
//   - per-user-connections "must not be added or removed".
//
// Absent and present count as a change for every immutable value.
//
// BrewMDM policy, not an Apple rule: PinningRevocationCheckRequired is also
// held fixed, so a replacement can neither relax nor tighten revocation
// checking.
func CheckReplacement(installed, replacement []byte) error {
	current, err := replacementMDMPayload(installed)
	if err != nil {
		return fmt.Errorf("%w: installed profile: %w", ErrReplacementRefused, err)
	}
	next, err := replacementMDMPayload(replacement)
	if err != nil {
		return fmt.Errorf("%w: replacement profile: %w", ErrReplacementRefused, err)
	}
	if current.identifier != next.identifier {
		return fmt.Errorf("%w: PayloadIdentifier differs, so the device would add rather than replace", ErrReplacementRefused)
	}
	for _, field := range []struct {
		name          string
		before, after *string
	}{
		{"Topic", current.mdm.Topic, next.mdm.Topic},
		{"ServerURL", current.mdm.ServerURL, next.mdm.ServerURL},
		{"CheckInURL", current.mdm.CheckInURL, next.mdm.CheckInURL},
		{"EnrollmentMode", current.mdm.EnrollmentMode, next.mdm.EnrollmentMode},
		{"AssignedManagedAppleID", current.mdm.AssignedManagedAppleID, next.mdm.AssignedManagedAppleID},
	} {
		if !equalPointer(field.before, field.after) {
			return fmt.Errorf("%w: %s must not change", ErrReplacementRefused, field.name)
		}
	}
	if !equalPointer(current.mdm.RequiredAppIDForMDM, next.mdm.RequiredAppIDForMDM) {
		return fmt.Errorf("%w: RequiredAppIDForMDM must not change", ErrReplacementRefused)
	}
	if !equalPointer(current.mdm.PinningRevocationCheckRequired, next.mdm.PinningRevocationCheckRequired) {
		return fmt.Errorf("%w: PinningRevocationCheckRequired must not change (BrewMDM policy)", ErrReplacementRefused)
	}
	if next.mdm.AccessRights != nil {
		before := 0
		if current.mdm.AccessRights != nil {
			before = *current.mdm.AccessRights
		}
		if added := *next.mdm.AccessRights &^ before; added != 0 {
			return fmt.Errorf("%w: AccessRights adds bits %d", ErrReplacementRefused, added)
		}
	}
	if slices.Contains(current.mdm.ServerCapabilities, capabilityPerUserConnections) != slices.Contains(next.mdm.ServerCapabilities, capabilityPerUserConnections) {
		return fmt.Errorf("%w: %s must not be added or removed", ErrReplacementRefused, capabilityPerUserConnections)
	}
	return nil
}

type parsedReplacement struct {
	identifier string
	mdm        replacementSubpayload
}

func replacementMDMPayload(raw []byte) (parsedReplacement, error) {
	var profile replacementProfile
	if err := plist.Unmarshal(raw, &profile); err != nil {
		return parsedReplacement{}, errors.New("not a configuration profile plist")
	}
	if profile.PayloadIdentifier == "" {
		return parsedReplacement{}, errors.New("PayloadIdentifier is missing")
	}
	var found *replacementSubpayload
	for index := range profile.PayloadContent {
		if profile.PayloadContent[index].PayloadType != "com.apple.mdm" {
			continue
		}
		if found != nil {
			return parsedReplacement{}, errors.New("more than one com.apple.mdm payload")
		}
		found = &profile.PayloadContent[index]
	}
	if found == nil {
		return parsedReplacement{}, errors.New("no com.apple.mdm payload")
	}
	return parsedReplacement{identifier: profile.PayloadIdentifier, mdm: *found}, nil
}

func equalPointer[T comparable](left, right *T) bool {
	if left == nil || right == nil {
		return left == right
	}
	return *left == *right
}
