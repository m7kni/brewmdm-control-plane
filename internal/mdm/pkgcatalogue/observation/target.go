package observation

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
)

const (
	IneligibleEnrolmentAbsent   = "enrolment-absent"
	IneligibleEnrolmentDisabled = "enrolment-disabled"
	IneligibleUserChannel       = "user-channel"
	IneligiblePlatform          = "unsupported-platform"
	IneligibleRights            = "missing-issued-rights"
	IneligibleGeneration        = "authentication-unknown"
)

// StandingCatalogueCoverage selects assignments of $1 that cover enrolment $2.
// Keep the active-endpoint, unique verified binding and current-group semantics
// in step with the catalogue's fleet projection. The target-first form avoids
// expanding all members of a group in a single scheduler transaction.
const StandingCatalogueCoverage = `a.item_id = $1 AND ` + StandingCatalogueEnrolmentCoverage

// StandingCatalogueEnrolmentCoverage is the same coverage without the item filter.
const StandingCatalogueEnrolmentCoverage = `(
 a.enrolment_id = $2 OR EXISTS (
 SELECT 1 FROM device_groups g WHERE g.id = a.group_id AND (
  EXISTS (SELECT 1 FROM device_group_enrolment_memberships m
          WHERE m.group_id = g.id AND m.revision = g.current_revision AND m.enrolment_id = $2)
  OR EXISTS (SELECT 1 FROM mdm_enrolments e
     JOIN mdm_agent_device_correlations c ON c.device_channel_id = e.device_channel_id AND c.status = 'verified'
     JOIN managed_endpoints endpoint ON endpoint.id = c.agent_device_id AND endpoint.status = 'active'
     JOIN device_group_memberships m ON m.endpoint_id = endpoint.id AND m.group_id = g.id AND m.revision = g.current_revision
     WHERE e.id = $2 AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
       AND NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations other
                       WHERE other.agent_device_id = endpoint.id AND other.id <> c.id AND other.status IN ('verified','high')))
 )))`

// Eligibility is why an enrolment cannot take a catalogue delivery ("" when it
// can) and its current generation when known.
type Eligibility struct {
	Reason     string
	Generation uuid.UUID
}

// CatalogueEligibility reads the eligibility of one enrolment.
func CatalogueEligibility(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (string, uuid.UUID, error) {
	result, err := CatalogueEligibilityMany(ctx, tx, []uuid.UUID{enrolment})
	return result[enrolment].Reason, result[enrolment].Generation, err
}

// CatalogueEligibilityMany reads the eligibility of every given enrolment.
func CatalogueEligibilityMany(ctx context.Context, tx pgx.Tx, enrolments []uuid.UUID) (map[uuid.UUID]Eligibility, error) {
	result := make(map[uuid.UUID]Eligibility, len(enrolments))
	for _, enrolment := range enrolments {
		result[enrolment] = Eligibility{Reason: IneligibleEnrolmentAbsent}
	}
	rows, err := tx.Query(ctx, `SELECT e.id, e.enabled AND NOT e.checked_out, e.user_channel_id IS NULL, d.authentication_generation, r.rights_mask
 FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id = e.device_channel_id
 LEFT JOIN mdm_issued_access_rights r ON r.enrolment_id = e.id WHERE e.id = ANY($1::uuid[])`, enrolments)
	if err != nil {
		return nil, err
	}
	rights := map[uuid.UUID]*int64{}
	open := []uuid.UUID{}
	var id uuid.UUID
	var enabled, deviceChannel bool
	var generation pgtype.UUID
	var mask *int64
	if _, err := pgx.ForEachRow(rows, []any{&id, &enabled, &deviceChannel, &generation, &mask}, func() error {
		current := Eligibility{}
		if generation.Valid {
			current.Generation = generation.Bytes
		}
		switch {
		case !enabled:
			current.Reason = IneligibleEnrolmentDisabled
		case !deviceChannel:
			current.Reason = IneligibleUserChannel
		default:
			rights[id] = mask
			open = append(open, id)
		}
		result[id] = current
		return nil
	}); err != nil {
		return nil, err
	}
	targets, err := validationtarget.ReadMany(ctx, tx, open)
	if err != nil {
		return nil, err
	}
	for _, id := range open {
		current := result[id]
		target, known := targets[id]
		if !known || target.Platform != "macos" {
			current.Reason = IneligiblePlatform
		} else if !mayInstall(target, rights[id]) {
			current.Reason = IneligibleRights
		} else if current.Generation == uuid.Nil {
			current.Reason = IneligibleGeneration
		}
		result[id] = current
	}
	return result, nil
}

func mayInstall(target schema.Target, rights *int64) bool {
	for _, request := range []string{"InstallEnterpriseApplication", "InstalledApplicationList"} {
		right, err := schema.RequiredAccessRight(request, target)
		if err != nil || rights == nil || !schema.AllowsAccessRight(*rights, right) {
			return false
		}
	}
	return true
}
