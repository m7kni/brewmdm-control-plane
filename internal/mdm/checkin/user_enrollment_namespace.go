package checkin

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/platform"
)

// Apple's TokenUpdate contract for Apple TV and Apple Watch only has the UDID
// device channel. Vision also has the EnrollmentID device channel for User
// Enrollment, but not the separate MDM user channel. Check the locked physical
// target, not a claimed platform from the token. Other platforms and unknown
// hardware keep their existing channel admission rules.
func refuseUnsupportedAppleFamilyChannel(physicalPlatform string, channel mdmboundary.EnrolmentChannel) error {
	switch physicalPlatform {
	case platform.TVOS, platform.WatchOS:
		if channel.Type != "device" {
			return ErrUnauthenticated
		}
	case platform.VisionOS:
		if channel.UserChannelID != "" {
			return ErrUnauthenticated
		}
	}
	return nil
}

// refuseUserEnrollmentNamespaceCollision keeps the two device-channel identity
// namespaces apart. A User Enrollment channel is keyed by EnrollmentID and has
// no serial number or UDID; a device channel is keyed by UDID. A message may
// not claim a channel that already belongs to the other namespace, and a User
// Enrollment may not claim a channel whose device row already carries a serial
// number or UDID, and a channel stays in the namespace it first authenticated in
// even when no identifier exists to expose the collision. The caller holds the device-channel lock. Every refusal is
// the same indistinguishable ErrUnauthenticated.
func refuseUserEnrollmentNamespaceCollision(ctx context.Context, tx pgx.Tx, channel mdmboundary.EnrolmentChannel) error {
	var collides bool
	err := tx.QueryRow(ctx, `
SELECT EXISTS (
         SELECT 1 FROM mdm_enrolments
         WHERE device_channel_id = $1
           AND (enrolment_type IN ('user-enrollment-device', 'user-enrollment')) <> $2::boolean)
    OR ($2::boolean AND EXISTS (
         SELECT 1 FROM mdm_devices
         WHERE device_channel_id = $1
           AND (serial_number IS NOT NULL OR hardware_udid IS NOT NULL OR provisioning_udid IS NOT NULL)))
    OR EXISTS (
         SELECT 1 FROM mdm_channel_identity_namespaces
         WHERE device_channel_id = $1
           AND (namespace = 'user-enrollment') <> $2::boolean)`,
		channel.DeviceChannelID, channel.IsUserEnrollment()).Scan(&collides)
	if err != nil {
		return err
	}
	if collides {
		return ErrUnauthenticated
	}
	return nil
}

// Account-driven Device Enrolment is a UDID lineage. The database
// separately requires fixed User Enrolment rights to bind an EnrollmentID.
func refuseDeviceEnrolmentInUserNamespace(ctx context.Context, tx pgx.Tx, signer [32]byte) error {
	var deviceEnrolment bool
	err := tx.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM mdm_issued_profile_identities identity
			JOIN mdm_account_driven_issuances issuance USING (challenge_sha256)
			WHERE identity.certificate_sha256=$1 AND issuance.mode='ADDE'
		)`, signer[:]).Scan(&deviceEnrolment)
	if err != nil {
		return err
	}
	if deviceEnrolment {
		return ErrUnauthenticated
	}
	return nil
}

// recordChannelNamespace remembers the namespace a channel first authenticated
// in. The device row must already exist; a later Authenticate in the other
// namespace was refused by refuseUserEnrollmentNamespaceCollision before this.
func recordChannelNamespace(ctx context.Context, tx pgx.Tx, channel mdmboundary.EnrolmentChannel) error {
	namespace := "device"
	if channel.IsUserEnrollment() {
		namespace = "user-enrollment"
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_channel_identity_namespaces(device_channel_id, namespace) VALUES($1, $2) ON CONFLICT (device_channel_id) DO NOTHING`, channel.DeviceChannelID, namespace)
	return err
}

// userEnrollmentFenceRefusal maps a database namespace/identity fence violation
// to the same indistinguishable refusal as the Go guards, and leaves every
// other error untouched.
func userEnrollmentFenceRefusal(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23514" {
		switch pg.ConstraintName {
		case "mdm_devices_user_enrollment_identity_check", "mdm_enrolments_user_enrollment_namespace_check", "mdm_agent_device_correlations_user_enrollment_check",
			"mdm_certificate_auth_associations_user_enrollment_kind_check", "mdm_issued_access_rights_user_enrollment_kind_check", "mdm_enrolments_fixed_rights_namespace_check":
			return ErrUnauthenticated
		}
	}
	return err
}
