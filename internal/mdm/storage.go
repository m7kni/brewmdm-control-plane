package mdm

import (
	"errors"

	nanomdm "github.com/micromdm/nanomdm/mdm"
)

var ErrInvalidEnrolmentChannel = errors.New("invalid MDM enrolment channel")

// EnrolmentChannel is the storage identity produced by NanoMDM's canonical
// Enrollment.Resolved implementation. The UUID enrolment row is downstream
// state; this normalised channel identity is its unique input key.
type EnrolmentChannel struct {
	NormalisedID    string
	DeviceChannelID string
	UserChannelID   string
	Type            string
}

// ResolveEnrolmentChannel preserves NanoMDM's device and user channel split.
// In particular, Shared iPad uses UserShortName through Resolved rather than
// treating the static shared-user sentinel as a user channel identifier.
func ResolveEnrolmentChannel(enrolment *nanomdm.Enrollment) (EnrolmentChannel, error) {
	// UDID and EnrollmentID name two disjoint identity namespaces. NanoMDM lets
	// a UDID silently win, so a message claiming both would be stored as an
	// owned device while the sender presents a User Enrollment identity.
	if enrolment != nil && enrolment.UDID != "" && (enrolment.EnrollmentID != "" || enrolment.EnrollmentUserID != "") {
		return EnrolmentChannel{}, ErrInvalidEnrolmentChannel
	}
	resolved := enrolment.Resolved()
	if err := resolved.Validate(); err != nil {
		return EnrolmentChannel{}, ErrInvalidEnrolmentChannel
	}
	result := EnrolmentChannel{DeviceChannelID: resolved.DeviceChannelID, Type: enrolmentType(resolved.Type)}
	if result.Type == "" {
		return EnrolmentChannel{}, ErrInvalidEnrolmentChannel
	}
	if !resolved.IsUserChannel {
		result.NormalisedID = resolved.DeviceChannelID
		return result, nil
	}
	if resolved.UserChannelID == "" {
		return EnrolmentChannel{}, ErrInvalidEnrolmentChannel
	}
	result.UserChannelID = resolved.UserChannelID
	result.NormalisedID = resolved.DeviceChannelID + ":" + resolved.UserChannelID
	return result, nil
}

// IsUserEnrollmentType reports whether a stored enrolment type belongs to the
// User Enrollment (BYOD) namespace, which is keyed by EnrollmentID alone.
func IsUserEnrollmentType(enrolmentType string) bool {
	return enrolmentType == "user-enrollment-device" || enrolmentType == "user-enrollment"
}

// IsUserEnrollment reports whether the channel is a User Enrollment channel.
// Its DeviceChannelID is the EnrollmentID, never a UDID or serial number.
func (channel EnrolmentChannel) IsUserEnrollment() bool {
	return IsUserEnrollmentType(channel.Type)
}

func enrolmentType(value nanomdm.EnrollType) string {
	switch value {
	case nanomdm.Device:
		return "device"
	case nanomdm.User:
		return "user"
	case nanomdm.SharediPad:
		return "shared-ipad"
	case nanomdm.UserEnrollmentDevice:
		return "user-enrollment-device"
	case nanomdm.UserEnrollment:
		return "user-enrollment"
	default:
		return ""
	}
}
