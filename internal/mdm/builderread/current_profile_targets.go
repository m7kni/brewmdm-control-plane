package builderread

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdminventory "github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
)

// DeliveryDeviceNameSQL uses a name from a unique confirmed agent link
// or the device channel's DeviceInformation result. The joins are at most one
// row per enrolment and never replace its typed identity.
const DeliveryDeviceNameSQL = `COALESCE(NULLIF(btrim(endpoint.name), ''), CASE WHEN jsonb_typeof(name_fact.value) = 'string'
  THEN NULLIF(btrim(name_fact.value #>> '{}'), '') END)`

// DeliveryDeviceNameJoinsSQL adds the name sources for the enrolment alias.
const DeliveryDeviceNameJoinsSQL = `
LEFT JOIN mdm_agent_device_correlations correlation ON correlation.device_channel_id = enrolment.device_channel_id
LEFT JOIN managed_endpoints endpoint ON endpoint.id = correlation.agent_device_id AND correlation.status='verified'
  AND (SELECT count(*) FROM mdm_agent_device_correlations other WHERE other.agent_device_id = correlation.agent_device_id) = 1
LEFT JOIN mdm_enrolments device_enrolment ON device_enrolment.normalised_id = enrolment.device_channel_id AND device_enrolment.user_channel_id IS NULL
LEFT JOIN mdm_inventory_facts name_fact ON name_fact.enrolment_id = device_enrolment.id AND name_fact.path = '` + mdminventory.DeviceNamePath + `'`

// CurrentProfileTarget is a library workflow state for one intended enrolment
// or a removal in progress. A receipt or an installed profile is not required.
type CurrentProfileTarget struct {
	EnrolmentID string  `json:"enrolmentId"`
	DeviceName  *string `json:"deviceName"`
	State       string  `json:"state"`
}

// Use the library's scoped, deduplicated classifications before filtering or
// paging. A device already counted as intended is never a pending removal.
const currentTargetsSQL = `, states AS (
    SELECT profile_identifier, enrolment_id, state FROM classified
    UNION ALL
    SELECT profile_identifier, enrolment_id, 'withdrawing' FROM prior_intent WHERE withdrawing
  ), targets AS (
    SELECT s.enrolment_id, s.state FROM states s JOIN projected USING(profile_identifier)
    CROSS JOIN filters f
    WHERE s.enrolment_id > f.after_id AND (f.wanted='all' OR s.state=f.wanted)
    ORDER BY s.enrolment_id LIMIT $1
  )
  SELECT t.enrolment_id::text, ` + DeliveryDeviceNameSQL + `, t.state
  FROM targets t JOIN mdm_enrolments enrolment ON enrolment.id=t.enrolment_id` + DeliveryDeviceNameJoinsSQL + `
  ORDER BY t.enrolment_id`

// ReadCurrentProfileTargets reads one page under the caller's joint library and
// delivery scope. The caller checks the requested profile in the same snapshot.
func ReadCurrentProfileTargets(ctx context.Context, tx pgx.Tx, scope Scope, profileID, cursor uuid.UUID, state string, limit uint64) ([]CurrentProfileTarget, error) {
	var rows pgx.Rows
	var err error
	if scope.Restricted {
		rows, err = tx.Query(ctx, scopedProfilesLibrarySQL+`, filters AS (SELECT $8::uuid AS after_id, $9::text AS wanted)`+currentTargetsSQL, limit, false, profileID, standingMacPayloadExclusions, standingIOSPayloadExclusions, scope.UserID, scope.Qualified, cursor, state)
	} else {
		rows, err = tx.Query(ctx, profilesLibrarySQL+`, filters AS (SELECT $6::uuid AS after_id, $7::text AS wanted)`+currentTargetsSQL, limit, false, profileID, standingMacPayloadExclusions, standingIOSPayloadExclusions, cursor, state)
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	items := []CurrentProfileTarget{}
	for rows.Next() {
		var target CurrentProfileTarget
		if err := rows.Scan(&target.EnrolmentID, &target.DeviceName, &target.State); err != nil {
			return nil, ErrUnavailable
		}
		items = append(items, target)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return items, nil
}
