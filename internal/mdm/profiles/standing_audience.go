package profiles

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// StandingProfilePlatformTx returns the positively qualified standing profile
// platform, or empty when this enrolment does not currently qualify. Callers
// must hold the target mutation scope when acting on this read. The live rights
// row is written by TokenUpdate and archived by Authenticate, not inherited
// from an earlier generation or read from an agent's device facts.
func StandingProfilePlatformTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, input RouteInputs, decision RouteDecision) (string, error) {
	target := input.Target
	if !standingProfileTarget(target) {
		return "", nil
	}
	var rights int64
	err := tx.QueryRow(ctx, `SELECT rights.rights_mask
FROM mdm_enrolments e
JOIN mdm_devices d USING(device_channel_id)
JOIN mdm_issued_access_rights rights ON rights.enrolment_id=e.id
WHERE e.id=$1 AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
AND e.token_update_tally>0 AND d.authentication_generation IS NOT NULL
AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
AND EXISTS(SELECT 1 FROM mdm_certificate_auth_associations association
 JOIN mdm_scep_identities identity ON identity.certificate_sha256=association.certificate_sha256
 JOIN mdm_issued_profile_identities issued ON issued.certificate_sha256=identity.certificate_sha256
 WHERE association.device_channel_id=e.device_channel_id AND identity.device_channel_id=e.device_channel_id
 AND identity.revoked_at IS NULL AND identity.expires_at>clock_timestamp()
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages retired WHERE retired.challenge_sha256=issued.challenge_sha256))`, enrolment).Scan(&rights)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !standingProfileRouteAllowed(target, decision.Route, rights) {
		return "", nil
	}
	return target.Platform, nil
}

// StandingProfileRoute identifies the route being previewed for an enrolment.
// A departing device can have deliveries on more than one persisted route.
type StandingProfileRoute struct {
	EnrolmentID uuid.UUID
	Route       Route
}

// StandingProfilePlatformsManyTx qualifies preview routes in one statement.
// The result omits ineligible routes and enrolments without route inputs.
func StandingProfilePlatformsManyTx(ctx context.Context, tx pgx.Tx, inputs map[uuid.UUID]RouteInputs, routes []StandingProfileRoute) (map[StandingProfileRoute]string, error) {
	platforms := make(map[StandingProfileRoute]string, len(routes))
	ids := make([]uuid.UUID, 0, len(routes))
	eligible := make(map[uuid.UUID][]StandingProfileRoute, len(routes))
	for _, route := range routes {
		id := route.EnrolmentID
		if _, found := eligible[id]; !found {
			input, ok := inputs[id]
			if !ok || !standingProfileTarget(input.Target) {
				continue
			}
			ids = append(ids, id)
		}
		eligible[id] = append(eligible[id], route)
	}
	if len(ids) == 0 {
		return platforms, nil
	}
	// Keep the eligibility predicate aligned with the single-device mutation read.
	rows, err := tx.Query(ctx, `SELECT e.id,rights.rights_mask
FROM mdm_enrolments e
JOIN mdm_devices d USING(device_channel_id)
JOIN mdm_issued_access_rights rights ON rights.enrolment_id=e.id
WHERE e.id=ANY($1::uuid[]) AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
AND e.token_update_tally>0 AND d.authentication_generation IS NOT NULL
AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
AND EXISTS(SELECT 1 FROM mdm_certificate_auth_associations association
 JOIN mdm_scep_identities identity ON identity.certificate_sha256=association.certificate_sha256
 JOIN mdm_issued_profile_identities issued ON issued.certificate_sha256=identity.certificate_sha256
 WHERE association.device_channel_id=e.device_channel_id AND identity.device_channel_id=e.device_channel_id
 AND identity.revoked_at IS NULL AND identity.expires_at>clock_timestamp()
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages retired WHERE retired.challenge_sha256=issued.challenge_sha256))`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var rights int64
		if err := rows.Scan(&id, &rights); err != nil {
			return nil, err
		}
		target := inputs[id].Target
		for _, route := range eligible[id] {
			if standingProfileRouteAllowed(target, route.Route, rights) {
				platforms[route] = target.Platform
			}
		}
	}
	return platforms, rows.Err()
}

func standingProfileTarget(target schema.Target) bool {
	return schema.ValidateTarget(target) == nil && target.Channel == "device" && target.Scope == "system" && target.Enrollment != "user" &&
		(target.Platform == "macos" || target.Platform == "ios")
}

func standingProfileRouteAllowed(target schema.Target, route Route, rights int64) bool {
	if route != RouteImperative {
		return true
	}
	right, err := schema.RequiredAccessRight("InstallProfile", target)
	return err == nil && right == "AllowInstallationRemoval" && schema.AllowsAccessRight(rights, right)
}
