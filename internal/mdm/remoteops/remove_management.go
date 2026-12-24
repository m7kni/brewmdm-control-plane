package remoteops

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// RemoveManagement is the console intent. Its Apple wire command is RemoveProfile.
const RemoveManagement = "RemoveManagement"

const removeProfile = "RemoveProfile"

// RemoveManagementState is an advisory read of the current enrolment and its
// latest removal request. Only authenticated CheckOut confirms removal from
// the device; an acknowledged command or server-side release does not.
type RemoveManagementState struct {
	Status        string     `json:"status"`
	Reason        *string    `json:"reason"`
	ObservedAt    *time.Time `json:"observedAt"`
	ReleaseUsable bool       `json:"releaseUsable"`
}

// CanRemoveManagement is the browser role and capability gate for this intent.
// Target eligibility and fresh authority are checked separately.
func CanRemoveManagement(principal auth.Principal) bool {
	return (principal.Role == authz.Owner || principal.Role == authz.Admin) && principal.Capabilities.Has(authz.DeviceDestructive)
}

func requireRemovalAuthority(ctx context.Context, tx pgx.Tx, actor, session uuid.UUID, now time.Time) error {
	// Take the existing authority locks before inspecting the role.
	if err := auth.RequireRoutineSessionCapability(ctx, tx, actor, session, now, authz.DeviceDestructive); err != nil {
		return removalAuthorityError(err)
	}
	principal, err := auth.ResolveSessionPrincipal(ctx, tx, actor, session, now, auth.LockNone)
	if err != nil {
		return removalAuthorityError(err)
	}
	if !CanRemoveManagement(principal) {
		return ErrForbidden
	}
	return removalAuthorityError(auth.RequireFreshSessionCapability(ctx, tx, actor, session, now, authz.DeviceDestructive))
}

func removalAuthorityError(err error) error {
	if errors.Is(err, auth.ErrSessionUnavailable) || errors.Is(err, pgx.ErrNoRows) {
		return ErrForbidden
	}
	return err
}

// ReadRemoveManagement is shared by the console read and the locked producer.
// The enrolment and rights passed by a writer must belong to that transaction.
func ReadRemoveManagement(ctx context.Context, tx pgx.Tx, id uuid.UUID, enrolmentState string, target schema.Target, rights *int64) (RemoveManagementState, error) {
	result := RemoveManagementState{Status: "not-requested"}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return result, err
	}
	// The command's creation time is written with the same database sample as
	// its audit event. Use that time and the command UUID, not the timestamp
	// alone. This also uses the audit table's time index, not a fleet-wide scan.
	err = tx.QueryRow(ctx, `SELECT CASE
		WHEN $4='retired' THEN 'unconfirmed'
		WHEN e.checked_out AND EXISTS (SELECT 1 FROM mdm_device_channel_release_receipts receipt
			WHERE receipt.device_channel_id=e.device_channel_id AND receipt.released_at=e.updated_at) THEN 'released'
		WHEN e.checked_out THEN 'checked-out'
		WHEN c.expires_at <= $3 OR q.state IN ('failed','parked','cancelled') THEN 'unconfirmed'
		WHEN q.state='acknowledged' THEN 'awaiting-check-out'
		WHEN q.state='in_flight' THEN 'sent'
		ELSE 'queued'
	END, CASE WHEN e.checked_out THEN e.updated_at ELSE q.updated_at END
	FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id JOIN mdm_enrolments e ON e.id=q.enrolment_id
	WHERE q.enrolment_id=$1 AND c.request_type='RemoveProfile' AND EXISTS (
		SELECT 1 FROM audit_events a WHERE a.occurred_at=c.created_at AND a.event_type='mdm.profile-removal.requested'
		AND a.subject_id=q.enrolment_id AND a.data->>'commandUuid'=c.command_uuid AND a.data->>'payloadIdentifier'=$2
	) ORDER BY q.queue_position DESC LIMIT 1`, id, enrol.ProfileIdentifier, now, enrolmentState).Scan(&result.Status, &result.ObservedAt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return result, err
	}
	if result.ObservedAt != nil {
		utc := result.ObservedAt.UTC()
		result.ObservedAt = &utc
	}
	var adeReason string
	if enrolmentState == "active" {
		ade, reason, err := removalADEProfile(ctx, tx, id, target.ADE)
		if err != nil {
			return result, err
		}
		result.ReleaseUsable = !ade
		adeReason = reason
	}
	var reason string
	switch {
	case enrolmentState != "active":
		reason = "Enrolment is " + enrolmentState + "."
	case result.Status == "queued" || result.Status == "sent" || result.Status == "awaiting-check-out":
		reason = "A removal request is already waiting for the device."
	default:
		reason = removalEligibility(target, rights)
		if reason == "" {
			reason = adeReason
		}
	}
	if reason != "" {
		result.Reason = &reason
	}
	return result, nil
}

func removalEligibility(target schema.Target, rights *int64) string {
	if target.Channel != "device" || target.Scope != "system" || (target.Enrollment != "device" && target.Enrollment != "supervised") || (target.OS != "macOS" && target.OS != "iOS") {
		return "Remove management needs a Mac, iPhone or iPad device enrolment, not User Enrollment."
	}
	right, err := schema.RequiredAccessRight(removeProfile, target)
	if err != nil || right != "AllowInstallationRemoval" || schema.ValidateKey(schema.FamilyCommand, removeProfile, "Identifier", target) != nil {
		return "The observed OS and enrolment do not support Remove management."
	}
	if rights == nil || !schema.AllowsAccessRight(*rights, right) {
		return "The issued profile does not allow profile removal."
	}
	return ""
}

func removalADEProfile(ctx context.Context, tx pgx.Tx, id uuid.UUID, projectedADE bool) (bool, string, error) {
	// Use the active signer's issued lineage, never the device's current ADE
	// assignment. The ADE projection can clear while that profile is installed.
	var lineages int
	var removable *bool
	err := tx.QueryRow(ctx, `SELECT count(DISTINCT issued.challenge_sha256), bool_and(
		CASE WHEN issued.claimed_udid=e.device_channel_id AND jsonb_typeof(p.definition->'is_mdm_removable')='boolean'
		THEN (p.definition->>'is_mdm_removable')::boolean END)
		FROM mdm_enrolments e
		JOIN mdm_certificate_auth_associations a ON a.device_channel_id=e.device_channel_id
		JOIN mdm_issued_profile_identities profile_identity USING (certificate_sha256)
		JOIN mdm_ade_profile_provenance issued ON issued.challenge_sha256=profile_identity.challenge_sha256
		LEFT JOIN mdm_ade_profiles p ON p.server_id=issued.server_id AND p.profile_uuid=issued.intended_profile_uuid
		WHERE e.id=$1`, id).Scan(&lineages, &removable)
	if err != nil {
		return false, "", err
	}
	if !projectedADE && lineages == 0 {
		return false, "", nil
	}
	if lineages != 1 || removable == nil {
		return true, "Removal is unavailable because the enrolled Automated Device Enrolment profile's removability is unknown.", nil
	}
	if !*removable {
		return true, "The enrolled Automated Device Enrolment profile is marked non-removable.", nil
	}
	return true, "", nil
}
