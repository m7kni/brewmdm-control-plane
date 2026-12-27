package layercompose

import (
	"context"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

type departingMac struct {
	enrolment                             uuid.UUID
	agent, carry                          *uuid.UUID
	standing                              bool
	route, cohort, unit, identifier, name string
}

// PreviewProfileRemovals compares the current delivery units with the selection
// after departure. An accepted generation names neither all current claimants
// nor necessarily the keys those assignments claim today.
func PreviewProfileRemovals(ctx context.Context, tx pgx.Tx, group uuid.UUID, members []uuid.UUID) ([]groups.ProfileRemoval, error) {
	rows, err := tx.Query(ctx, `WITH kept AS MATERIALIZED (SELECT unnest($2::uuid[]) AS id), macs AS (
 SELECT e.id AS enrolment_id,link.agent_device_id
 FROM mdm_enrolments e
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.platform='macos'
 LEFT JOIN mdm_agent_device_correlations link ON link.device_channel_id=e.device_channel_id AND link.status IN ('verified','high')
 WHERE e.enabled AND NOT e.checked_out AND e.enrolment_type='device'
 AND NOT EXISTS (SELECT FROM kept WHERE kept.id=e.id)
 AND NOT EXISTS (SELECT FROM kept WHERE kept.id=link.agent_device_id)
), leaving AS (
 SELECT profile_target.* FROM macs profile_target JOIN device_groups g ON g.id=$1
 `+mdm.ProfileGroupMembershipSQL+`
 WHERE `+mdm.CurrentProfileGroupMemberSQL+`
), targets AS MATERIALIZED (
 SELECT profile_target.*,
 CASE WHEN profile_target.agent_device_id IS NULL AND EXISTS (
    SELECT FROM jsonb_array_elements(ev.claim_inputs) c WHERE c->>'selectorKind'='group'
    AND c->>'mdmMembership' IS DISTINCT FROM 'true'
 ) THEN ev.id END AS carry,
 EXISTS (SELECT FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r
 ON r.assignment_id=a.id AND r.revision=a.current_revision WHERE a.selector_kind='all-devices' AND r.state='claim') AS standing,
 EXISTS (SELECT FROM mdm_layer_assignments a WHERE a.enrolment_id=profile_target.enrolment_id) AS personal,
 ARRAY(SELECT g.id FROM device_groups g
 `+mdm.ProfileGroupMembershipSQL+`
 WHERE g.id<>$1 AND `+mdm.CurrentProfileGroupMemberSQL+`
 AND EXISTS(SELECT FROM mdm_layer_assignments a WHERE a.group_id=g.id) ORDER BY g.id)::text AS roster
 FROM leaving profile_target
 LEFT JOIN mdm_layer_device_state state USING(enrolment_id)
 LEFT JOIN mdm_layer_evaluations ev ON ev.id=state.accepted_evaluation_id
)
SELECT t.enrolment_id,t.agent_device_id,t.carry,t.standing,a.desired_route,
 CASE WHEN t.personal OR t.standing OR t.carry IS NOT NULL THEN t.enrolment_id::text ELSE t.roster END,
 u.compile_unit,p.profile_identifier,coalesce(nullif(p.display_name,''),p.profile_identifier)
FROM targets t JOIN mdm_layer_units u USING(enrolment_id)
JOIN mdm_profile_assignments a ON a.id=u.profile_assignment_id AND a.owner='layer' AND a.desired_present AND a.layer_generation=u.authority_generation
JOIN mdm_profiles p ON p.id=u.profile_id
ORDER BY p.profile_identifier,9`, group, members)
	if err != nil {
		return nil, err
	}
	deliveries, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (departingMac, error) {
		var m departingMac
		err := row.Scan(&m.enrolment, &m.agent, &m.carry, &m.standing, &m.route, &m.cohort, &m.unit, &m.identifier, &m.name)
		return m, err
	})
	if err != nil {
		return nil, err
	}
	var ids []uuid.UUID
	var routes []profiles.StandingProfileRoute
	seen := make(map[uuid.UUID]bool)
	seenRoutes := make(map[profiles.StandingProfileRoute]bool)
	for _, m := range deliveries {
		if !m.standing {
			continue
		}
		if !seen[m.enrolment] {
			seen[m.enrolment] = true
			ids = append(ids, m.enrolment)
		}
		key := m.standingRoute()
		if !seenRoutes[key] {
			seenRoutes[key] = true
			routes = append(routes, key)
		}
	}
	inputs, err := profiles.ReadLayerRouteInputsManyTx(ctx, tx, ids, profiles.RoutingConfig{})
	if err != nil {
		return nil, err
	}
	platforms, err := profiles.StandingProfilePlatformsManyTx(ctx, tx, inputs, routes)
	if err != nil {
		return nil, err
	}
	// Ordinary group assignments are identical across a roster in this
	// repeatable-read transaction. Device claims, carried revisions and standing
	// library pins need their own selection. FileVault also binds to the Mac.
	cache := map[string]map[string]bool{}
	var removed []groups.ProfileRemoval
	for _, m := range deliveries {
		key := m.route + m.cohort
		units, ok := cache[key]
		if !ok {
			input, found := inputs[m.enrolment]
			if m.standing && !found {
				continue
			}
			var reusable bool
			units, reusable, err = m.remainingUnits(ctx, tx, group, input.Target, platforms[m.standingRoute()])
			if err != nil {
				return nil, err
			}
			if reusable {
				cache[key] = units
			}
		}
		// A rejected or conflicting generation retains the previous delivery.
		if units == nil || units[m.unit] {
			continue
		}
		if len(removed) == 0 || removed[len(removed)-1].Identifier != m.identifier {
			removed = append(removed, groups.ProfileRemoval{Identifier: m.identifier, Name: m.name})
		}
		removed[len(removed)-1].DeviceCount++
	}
	return removed, nil
}

func (m departingMac) standingRoute() profiles.StandingProfileRoute {
	return profiles.StandingProfileRoute{EnrolmentID: m.enrolment, Route: profiles.Route(m.route)}
}

func (m departingMac) remainingUnits(ctx context.Context, tx pgx.Tx, group uuid.UUID, target schema.Target, platform string) (map[string]bool, bool, error) {
	targeting := "none"
	if m.agent != nil {
		targeting = "live"
	}
	w := Worker{}
	claims, err := w.loadProfileClaims(ctx, tx, m.enrolment, m.agent, targeting, platform)
	if err != nil {
		return nil, false, err
	}
	if m.standing {
		if err := retainStandingLibraryRevision(ctx, tx, m.enrolment, claims); err != nil {
			return nil, false, err
		}
		claims = filterStandingProfilePlatform(claims, target)
	}
	if m.carry != nil {
		live := map[uuid.UUID]bool{group: true}
		for _, c := range claims {
			if c.mdmMembership {
				live[c.selectorID] = true
			}
		}
		extra, err := w.loadCarriedClaims(ctx, tx, *m.carry, live)
		if err != nil {
			return nil, false, err
		}
		claims = append(claims, extra...)
	}
	claims = slices.DeleteFunc(claims, func(c layerClaim) bool { return c.selector == "group" && c.selectorID == group })
	reusable := !slices.ContainsFunc(claims, func(c layerClaim) bool { return c.documentID != nil || c.filevaultInvalid })
	entries, sources, status := mapClaims(claims)
	if status != "selected" {
		return nil, reusable, nil
	}
	result := layering.EvaluateC1(entries, layering.Target{Device: m.enrolment.String(), ProfileRoute: m.route})
	if result.Status != "selected" {
		return nil, reusable, nil
	}
	units := map[string]bool{}
	for _, winner := range result.Entries {
		if winner.Desired == "present" {
			units[layerReplayUnit(winner.Key, sources[winner.Source.AssignmentID])] = true
		}
	}
	return units, reusable, nil
}
