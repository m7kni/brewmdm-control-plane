package builderread

import (
	"maps"
	"slices"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/standingprofile"
)

var (
	standingMacPayloadExclusions = standingPayloadExclusions("macOS")
	standingIOSPayloadExclusions = standingPayloadExclusions("iOS")
)

func standingPayloadExclusions(os string) []string {
	excluded := make(map[string]struct{})
	for _, item := range schema.Items {
		if item.Family == schema.FamilyProfile && item.Path == "" && schema.ProfilePayloadUnavailableOnOS(item.Name, os) {
			excluded[item.Name] = struct{}{}
		}
	}
	return slices.Sorted(maps.Keys(excluded))
}

// visibleProfilesCTESQL resolves visible active enrolments and every profile
// revision currently assigned to at least one visible enrolment through a live
// direct, layer or cohort assignment. It expects $userParam (uuid),
// $qualifiedParam (uuid[]), $macExcl (text[]) and $iosExcl (text[]).
func visibleProfilesCTESQL(userParam, qualifiedParam, macExcl, iosExcl string) string {
	return `WITH access_scope AS MATERIALIZED (
    SELECT fleet, group_id FROM public.access_rows(` + userParam + `::uuid, ` + qualifiedParam + `::uuid[], false, NULL::uuid[])
  ), active AS MATERIALIZED (
    SELECT DISTINCT e.id, e.device_channel_id, d.platform, d.authentication_generation
    FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
    WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
      AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
      AND (
        EXISTS (SELECT 1 FROM access_scope WHERE fleet)
        OR EXISTS (SELECT 1 FROM access_scope sc JOIN device_groups dg ON dg.id=sc.group_id JOIN device_group_enrolment_memberships dm ON dm.group_id=dg.id AND dm.revision=dg.current_revision WHERE dm.enrolment_id=e.id)
        OR EXISTS (SELECT 1 FROM mdm_agent_device_correlations corr JOIN access_scope sc ON NOT sc.fleet JOIN device_groups dg ON dg.id=sc.group_id JOIN device_group_memberships dm ON dm.group_id=dg.id AND dm.revision=dg.current_revision WHERE corr.device_channel_id=e.device_channel_id AND corr.status='verified' AND dm.endpoint_id=corr.agent_device_id)
      )
  ), visible_profile_rows AS MATERIALIZED (
    SELECT DISTINCT p.id AS profile_id, p.profile_identifier
    FROM mdm_profile_assignments a
    JOIN active e ON e.id=a.enrolment_id
    JOIN mdm_profiles p ON p.id=a.desired_profile_id
    WHERE a.owner='direct' AND a.desired_present AND p.source<>'layer_compiled' AND p.archived_at IS NULL
    UNION
    SELECT DISTINCT p.id, p.profile_identifier
    FROM mdm_layer_assignments a
    JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision AND r.state='claim'
    JOIN mdm_profiles p ON p.id=r.profile_id
    JOIN active e ON e.id=a.enrolment_id
    WHERE a.authoring_kind='profile' AND a.selector_kind='device' AND p.source<>'layer_compiled' AND p.archived_at IS NULL
    UNION
    SELECT DISTINCT p.id, p.profile_identifier
    FROM mdm_layer_assignments a
    JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision AND r.state='claim'
    JOIN mdm_profiles p ON p.id=r.profile_id
    JOIN device_groups g ON g.id=a.group_id
    WHERE a.authoring_kind='profile' AND a.selector_kind='group' AND p.source<>'layer_compiled' AND p.archived_at IS NULL
      AND (
        EXISTS (SELECT 1 FROM device_group_enrolment_memberships m JOIN active e ON e.id=m.enrolment_id WHERE m.group_id=g.id AND m.revision=g.current_revision)
        OR EXISTS (SELECT 1 FROM device_group_memberships m JOIN mdm_agent_device_correlations corr ON corr.agent_device_id=m.endpoint_id AND corr.status='verified' JOIN active e ON e.device_channel_id=corr.device_channel_id WHERE m.group_id=g.id AND m.revision=g.current_revision)
      )
    UNION
    SELECT DISTINCT body.id, body.profile_identifier
    FROM mdm_layer_assignments a
    JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision AND r.state='claim'
    JOIN active e ON a.selector_kind='all-devices' AND e.platform IN ('macos','ios') AND (a.selector_platform IS NULL OR a.selector_platform=e.platform)
    CROSS JOIN LATERAL (SELECT r.profile_id, e.id AS enrolment_id) pin
    LEFT JOIN LATERAL (` + standingprofile.EffectiveRevisionSQL + `) selected ON true
    JOIN mdm_profiles body ON body.id=COALESCE(selected.profile_id, r.profile_id)
    WHERE a.authoring_kind='profile' AND body.source<>'layer_compiled' AND body.archived_at IS NULL
      AND NOT (body.payload_types && COALESCE(CASE e.platform WHEN 'macos' THEN ` + macExcl + `::text[] ELSE ` + iosExcl + `::text[] END, ARRAY[]::text[]))
      AND (a.selector_platform IS DISTINCT FROM 'ios' OR NOT mdm_profile_matches_excluded_group(e.id,
        ARRAY(SELECT x.group_id FROM mdm_standing_profile_exclusions x WHERE x.assignment_id=a.id)))
    UNION
    SELECT DISTINCT p.id, p.profile_identifier
    FROM mdm_cohort_target_heads target
    JOIN active e ON e.id=target.enrolment_id AND e.authentication_generation=target.authentication_generation
    JOIN mdm_cohort_desired_revisions revision ON revision.id=target.effective_revision_id
    JOIN mdm_profiles p ON p.id=(revision.body #>> '{proposal,sourceId}')::uuid
    WHERE target.desired_present AND revision.body #>> '{proposal,kind}'='profile'
      AND p.source<>'layer_compiled' AND p.archived_at IS NULL
  )`
}

var scopedProfilesLibrarySQL = visibleProfilesCTESQL("$6", "$7", "$4", "$5") + `, heads AS (
    SELECT DISTINCT ON (p.profile_identifier) p.id, p.profile_identifier, p.display_name, p.payload_types, p.created_at,
      CASE p.source WHEN 'editor_pppc' THEN 'pppc' WHEN 'editor_filevault' THEN 'filevault' WHEN 'editor_sysext' THEN 'sysext' ELSE '' END AS editor_kind,
      library.revision::bigint AS library_revision
    FROM mdm_profiles p
    JOIN visible_profile_rows vp ON vp.profile_id = p.id
    LEFT JOIN mdm_profile_library_revisions library ON library.profile_id = p.id
    WHERE ($3::uuid IS NULL OR p.profile_identifier = (
      SELECT vp2.profile_identifier FROM visible_profile_rows vp2 WHERE vp2.profile_id = $3 LIMIT 1
    ))
    ORDER BY p.profile_identifier, library.revision DESC NULLS LAST, p.created_at DESC, p.id DESC
  ), claims AS MATERIALIZED (
    SELECT a.id, a.selector_kind, a.selector_platform, a.enrolment_id, a.group_id,
      r.revision, lp.profile_identifier, lp.id AS profile_id
    FROM mdm_layer_assignments a
    JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision AND r.state='claim'
    JOIN mdm_profiles lp ON lp.id=r.profile_id
    JOIN heads h USING (profile_identifier)
    WHERE a.authoring_kind='profile'
  ), layer_counts AS (
    SELECT c.profile_identifier,
      count(*) FILTER (WHERE c.selector_kind='group' AND c.group_id IN (SELECT group_id FROM access_scope WHERE NOT fleet)) AS groups,
      count(*) FILTER (WHERE c.selector_kind='device' AND c.enrolment_id IN (SELECT id FROM active)) AS devices,
      array_agg(DISTINCT g.name ORDER BY g.name) FILTER (WHERE g.id IS NOT NULL) AS group_names,
      array_agg(DISTINCT g.id::text ORDER BY g.id::text) FILTER (WHERE g.id IS NOT NULL) AS group_ids,
      array_agg(DISTINCT COALESCE(c.selector_platform,'supported') ORDER BY COALESCE(c.selector_platform,'supported'))
        FILTER (WHERE c.selector_kind='all-devices') AS standing_platforms
    FROM claims c LEFT JOIN device_groups g ON $2::boolean AND g.id=c.group_id
      AND g.id IN (SELECT group_id FROM access_scope WHERE NOT fleet)
    GROUP BY c.profile_identifier
  ), claim_targets AS MATERIALIZED (
    SELECT c.profile_identifier, e.id AS enrolment_id, c.id AS assignment_id, c.revision
    FROM claims c JOIN active e ON e.id=c.enrolment_id WHERE c.selector_kind='device'
    UNION
    SELECT c.profile_identifier, e.id, c.id, c.revision FROM claims c JOIN device_groups g ON g.id=c.group_id
    JOIN device_group_enrolment_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
    JOIN active e ON e.id=m.enrolment_id
    WHERE c.selector_kind='group'
    UNION
    SELECT c.profile_identifier, e.id, c.id, c.revision FROM claims c JOIN device_groups g ON g.id=c.group_id
    JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
    JOIN mdm_agent_device_correlations correlation ON correlation.agent_device_id=m.endpoint_id AND correlation.status='verified'
    JOIN active e ON e.device_channel_id=correlation.device_channel_id
    WHERE c.selector_kind='group'
    UNION
    SELECT c.profile_identifier, e.id, c.id, c.revision FROM claims c
    JOIN active e ON c.selector_kind='all-devices'
      AND e.platform IN ('macos','ios') AND (c.selector_platform IS NULL OR c.selector_platform=e.platform)
    CROSS JOIN LATERAL (SELECT c.profile_id, e.id AS enrolment_id) pin
    LEFT JOIN LATERAL (` + standingprofile.EffectiveRevisionSQL + `) selected ON true
    JOIN mdm_profiles body ON body.id=COALESCE(selected.profile_id,c.profile_id)
    WHERE NOT (body.payload_types && COALESCE(CASE e.platform WHEN 'macos' THEN $4::text[] ELSE $5::text[] END, ARRAY[]::text[]))
      AND (c.selector_platform IS DISTINCT FROM 'ios' OR NOT mdm_profile_matches_excluded_group(e.id,
        ARRAY(SELECT x.group_id FROM mdm_standing_profile_exclusions x WHERE x.assignment_id=c.id)))
  ), direct AS (
    SELECT p.profile_identifier, p.enrolment_id, p.desired_present, p.transition_state,
      p.effective_profile_id=p.desired_profile_id AS applied
    FROM heads h JOIN mdm_profile_assignments p USING(profile_identifier)
    JOIN active e ON e.id=p.enrolment_id
    WHERE p.owner='direct'
  ), intended AS (
    SELECT profile_identifier, enrolment_id FROM direct WHERE desired_present
    UNION
    SELECT profile_identifier, enrolment_id FROM claim_targets
    UNION
    SELECT p.profile_identifier, target.enrolment_id
    FROM mdm_cohort_target_heads target
    JOIN active e ON e.id=target.enrolment_id AND e.authentication_generation=target.authentication_generation
    JOIN mdm_cohort_desired_revisions revision ON revision.id=target.effective_revision_id
    JOIN mdm_profiles p ON p.id=(revision.body #>> '{proposal,sourceId}')::uuid
    JOIN heads h USING(profile_identifier)
    WHERE target.desired_present AND revision.body #>> '{proposal,kind}'='profile'
  ), layer_delivery AS (
    SELECT t.profile_identifier, t.enrolment_id,
      bool_or(delivery.transition_state='failed' OR EXISTS (
        SELECT 1 FROM mdm_profile_delivery_issues issue WHERE issue.assignment_id=delivery.id AND issue.state IN ('parked','failed')
      )) AS failed,
      bool_and(COALESCE(delivery.transition_state='effective' AND delivery.effective_profile_id=delivery.desired_profile_id,false)) AS applied
    FROM claim_targets t
    JOIN mdm_layer_device_state state ON state.enrolment_id=t.enrolment_id AND state.dirty_seq=state.evaluated_seq
    JOIN mdm_layer_evaluations latest ON latest.id=state.latest_evaluation_id AND latest.enrolment_id=t.enrolment_id
      AND latest.status IN ('selected','unchanged')
    JOIN mdm_layer_generation_entries entry ON entry.enrolment_id=t.enrolment_id AND entry.generation=state.accepted_generation
      AND entry.source_assignment_id=t.assignment_id AND entry.source_revision=t.revision AND entry.desired='present'
    LEFT JOIN mdm_layer_units unit ON unit.enrolment_id=entry.enrolment_id AND unit.compile_unit=entry.compile_unit
    LEFT JOIN mdm_profile_assignments delivery ON delivery.id=unit.profile_assignment_id AND delivery.owner='layer'
      AND delivery.enrolment_id=entry.enrolment_id AND delivery.layer_generation=unit.authority_generation AND delivery.desired_present
      AND (unit.authority_generation=entry.generation OR EXISTS (
        SELECT 1 FROM mdm_layer_generation_entries contributor
        WHERE contributor.enrolment_id=entry.enrolment_id AND contributor.generation=unit.authority_generation
          AND contributor.canonical_key=entry.canonical_key AND contributor.compile_unit=entry.compile_unit
          AND contributor.source_assignment_id=entry.source_assignment_id AND contributor.source_revision=entry.source_revision
      ))
    GROUP BY t.profile_identifier,t.enrolment_id
  ), layer_refusals AS (
    SELECT DISTINCT t.profile_identifier,t.enrolment_id
    FROM claim_targets t
    JOIN mdm_layer_device_state state ON state.enrolment_id=t.enrolment_id AND state.dirty_seq=state.evaluated_seq
    JOIN mdm_layer_evaluations latest ON latest.id=state.latest_evaluation_id AND latest.enrolment_id=t.enrolment_id
    WHERE latest.rejection_claimants @> jsonb_build_array(jsonb_build_object('assignmentId',t.assignment_id,'revision',t.revision))
  ), classified AS (
    SELECT i.profile_identifier, i.enrolment_id,
      CASE WHEN d.desired_present AND d.transition_state='failed' THEN 'failed'
           WHEN d.desired_present AND d.transition_state='effective' AND d.applied THEN 'deployed'
           WHEN d.desired_present THEN 'pending'
           WHEN l.failed OR r.enrolment_id IS NOT NULL THEN 'failed'
           WHEN l.applied THEN 'deployed' ELSE 'pending' END AS state
    FROM intended i LEFT JOIN direct d USING(profile_identifier,enrolment_id)
    LEFT JOIN layer_delivery l USING(profile_identifier,enrolment_id)
    LEFT JOIN layer_refusals r USING(profile_identifier,enrolment_id)
  ), totals AS (
    SELECT profile_identifier, count(*) AS total, count(*) FILTER (WHERE state='deployed') AS ok,
      count(*) FILTER (WHERE state='pending') AS warn, count(*) FILTER (WHERE state='failed') AS fail
    FROM classified GROUP BY profile_identifier
  ), history AS (
    SELECT d.profile_identifier, count(*) AS ever_assigned,
      count(*) FILTER (WHERE NOT d.desired_present AND d.transition_state<>'absent' AND i.enrolment_id IS NULL) AS withdrawing
    FROM direct d LEFT JOIN intended i USING(profile_identifier,enrolment_id) GROUP BY d.profile_identifier
  ), projected AS (
    SELECT h.*,
      (SELECT count(DISTINCT vp.profile_id) FROM visible_profile_rows vp WHERE vp.profile_identifier=h.profile_identifier) AS revision_count,
      COALESCE(t.total,0) AS total, COALESCE(t.ok,0) AS ok, COALESCE(t.warn,0) AS warn, COALESCE(t.fail,0) AS fail,
      COALESCE(history.withdrawing,0) AS withdrawing, COALESCE(history.ever_assigned,0) AS ever_assigned,
      COALESCE(l.groups,0) AS layer_groups, COALESCE(l.devices,0) AS layer_devices,
      CASE WHEN $2::boolean THEN COALESCE(l.group_names,ARRAY[]::text[]) END AS group_names,
      l.group_ids, l.standing_platforms
    FROM heads h LEFT JOIN totals t USING(profile_identifier) LEFT JOIN history USING(profile_identifier)
    LEFT JOIN layer_counts l USING(profile_identifier)
    WHERE $3::uuid IS NULL OR h.id=$3
  )`

// Read intent from current group rosters, standing selectors and publication
// target heads, independently of whether a worker has evaluated or delivered
// them. Delivery comes from the accepted generation's current compile units,
// never from historical receipts or from the selector itself.
const profileTargetsSQL = `
  , claims AS MATERIALIZED (
    SELECT a.id, a.selector_kind, a.selector_platform, a.enrolment_id, a.group_id,
      r.revision, lp.profile_identifier, lp.id AS profile_id
    FROM mdm_layer_assignments a
    JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision AND r.state='claim'
    JOIN mdm_profiles lp ON lp.id=r.profile_id
    JOIN heads h USING (profile_identifier)
    WHERE a.authoring_kind='profile'
  ), layer_counts AS (
    SELECT c.profile_identifier, count(*) FILTER (WHERE c.selector_kind='group') AS groups,
      count(*) FILTER (WHERE c.selector_kind='device') AS devices,
      array_agg(DISTINCT g.name ORDER BY g.name) FILTER (WHERE g.id IS NOT NULL) AS group_names,
      array_agg(DISTINCT g.id::text ORDER BY g.id::text) FILTER (WHERE g.id IS NOT NULL) AS group_ids,
      array_agg(DISTINCT COALESCE(c.selector_platform,'supported') ORDER BY COALESCE(c.selector_platform,'supported'))
        FILTER (WHERE c.selector_kind='all-devices') AS standing_platforms
    FROM claims c LEFT JOIN device_groups g ON $2::boolean AND g.id=c.group_id
    GROUP BY c.profile_identifier
  ), active AS MATERIALIZED (
    SELECT e.id, e.device_channel_id, d.platform, d.authentication_generation
    FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
    WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
      AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
  ), claim_targets AS MATERIALIZED (
    SELECT c.profile_identifier, e.id AS enrolment_id, c.id AS assignment_id, c.revision
    FROM claims c JOIN active e ON e.id=c.enrolment_id WHERE c.selector_kind='device'
    UNION
    SELECT c.profile_identifier, e.id, c.id, c.revision FROM claims c JOIN device_groups g ON g.id=c.group_id
    JOIN device_group_enrolment_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
    JOIN active e ON e.id=m.enrolment_id
    WHERE c.selector_kind='group'
    UNION
    SELECT c.profile_identifier, e.id, c.id, c.revision FROM claims c JOIN device_groups g ON g.id=c.group_id
    JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
    JOIN mdm_agent_device_correlations correlation ON correlation.agent_device_id=m.endpoint_id AND correlation.status='verified'
    JOIN active e ON e.device_channel_id=correlation.device_channel_id
    WHERE c.selector_kind='group'
    UNION
    SELECT c.profile_identifier, e.id, c.id, c.revision FROM claims c
    JOIN active e ON c.selector_kind='all-devices'
      AND e.platform IN ('macos','ios') AND (c.selector_platform IS NULL OR c.selector_platform=e.platform)
    CROSS JOIN LATERAL (SELECT c.profile_id, e.id AS enrolment_id) pin
    LEFT JOIN LATERAL (` + standingprofile.EffectiveRevisionSQL + `) selected ON true
    JOIN mdm_profiles body ON body.id=COALESCE(selected.profile_id,c.profile_id)
    WHERE NOT (body.payload_types && COALESCE(CASE e.platform WHEN 'macos' THEN $4::text[] ELSE $5::text[] END, ARRAY[]::text[]))
      AND (c.selector_platform IS DISTINCT FROM 'ios' OR NOT mdm_profile_matches_excluded_group(e.id,
        ARRAY(SELECT x.group_id FROM mdm_standing_profile_exclusions x WHERE x.assignment_id=c.id)))
  ), direct AS (
    SELECT p.profile_identifier, p.enrolment_id, p.desired_present, p.transition_state,
      p.effective_profile_id=p.desired_profile_id AS applied
    FROM heads h JOIN mdm_profile_assignments p USING(profile_identifier) WHERE p.owner='direct'
  ), intended AS (
    SELECT profile_identifier, enrolment_id FROM direct WHERE desired_present
    UNION
    SELECT profile_identifier, enrolment_id FROM claim_targets
    UNION
    SELECT p.profile_identifier, target.enrolment_id
    FROM mdm_cohort_target_heads target
    JOIN active e ON e.id=target.enrolment_id AND e.authentication_generation=target.authentication_generation
    JOIN mdm_cohort_desired_revisions revision ON revision.id=target.effective_revision_id
    JOIN mdm_profiles p ON p.id=(revision.body #>> '{proposal,sourceId}')::uuid
    JOIN heads h USING(profile_identifier)
    WHERE target.desired_present AND revision.body #>> '{proposal,kind}'='profile'
  ), layer_delivery AS (
    SELECT t.profile_identifier, t.enrolment_id,
      bool_or(delivery.transition_state='failed' OR EXISTS (
        SELECT 1 FROM mdm_profile_delivery_issues issue WHERE issue.assignment_id=delivery.id AND issue.state IN ('parked','failed')
      )) AS failed,
      bool_and(COALESCE(delivery.transition_state='effective' AND delivery.effective_profile_id=delivery.desired_profile_id,false)) AS applied
    FROM claim_targets t
    JOIN mdm_layer_device_state state ON state.enrolment_id=t.enrolment_id AND state.dirty_seq=state.evaluated_seq
    JOIN mdm_layer_evaluations latest ON latest.id=state.latest_evaluation_id AND latest.enrolment_id=t.enrolment_id
      AND latest.status IN ('selected','unchanged')
    JOIN mdm_layer_generation_entries entry ON entry.enrolment_id=t.enrolment_id AND entry.generation=state.accepted_generation
      AND entry.source_assignment_id=t.assignment_id AND entry.source_revision=t.revision AND entry.desired='present'
    LEFT JOIN mdm_layer_units unit ON unit.enrolment_id=entry.enrolment_id AND unit.compile_unit=entry.compile_unit
    LEFT JOIN mdm_profile_assignments delivery ON delivery.id=unit.profile_assignment_id AND delivery.owner='layer'
      AND delivery.enrolment_id=entry.enrolment_id AND delivery.layer_generation=unit.authority_generation AND delivery.desired_present
      AND (unit.authority_generation=entry.generation OR EXISTS (
        SELECT 1 FROM mdm_layer_generation_entries contributor
        WHERE contributor.enrolment_id=entry.enrolment_id AND contributor.generation=unit.authority_generation
          AND contributor.canonical_key=entry.canonical_key AND contributor.compile_unit=entry.compile_unit
          AND contributor.source_assignment_id=entry.source_assignment_id AND contributor.source_revision=entry.source_revision
      ))
    GROUP BY t.profile_identifier,t.enrolment_id
  ), layer_refusals AS (
    SELECT DISTINCT t.profile_identifier,t.enrolment_id
    FROM claim_targets t
    JOIN mdm_layer_device_state state ON state.enrolment_id=t.enrolment_id AND state.dirty_seq=state.evaluated_seq
    JOIN mdm_layer_evaluations latest ON latest.id=state.latest_evaluation_id AND latest.enrolment_id=t.enrolment_id
    WHERE latest.rejection_claimants @> jsonb_build_array(jsonb_build_object('assignmentId',t.assignment_id,'revision',t.revision))
  ), classified AS (
    SELECT i.profile_identifier, i.enrolment_id,
      CASE WHEN d.desired_present AND d.transition_state='failed' THEN 'failed'
           WHEN d.desired_present AND d.transition_state='effective' AND d.applied THEN 'deployed'
           WHEN d.desired_present THEN 'pending'
           WHEN l.failed OR r.enrolment_id IS NOT NULL THEN 'failed'
           WHEN l.applied THEN 'deployed' ELSE 'pending' END AS state
    FROM intended i LEFT JOIN direct d USING(profile_identifier,enrolment_id)
    LEFT JOIN layer_delivery l USING(profile_identifier,enrolment_id)
    LEFT JOIN layer_refusals r USING(profile_identifier,enrolment_id)
  ), totals AS (
    SELECT profile_identifier, count(*) AS total, count(*) FILTER (WHERE state='deployed') AS ok,
      count(*) FILTER (WHERE state='pending') AS warn, count(*) FILTER (WHERE state='failed') AS fail
    FROM classified GROUP BY profile_identifier
  ), history AS (
    SELECT d.profile_identifier, count(*) AS ever_assigned,
      count(*) FILTER (WHERE NOT d.desired_present AND d.transition_state<>'absent' AND i.enrolment_id IS NULL) AS withdrawing
    FROM direct d LEFT JOIN intended i USING(profile_identifier,enrolment_id) GROUP BY d.profile_identifier
  ), projected AS (
    SELECT h.*, COALESCE(h.library_revision, (SELECT count(*) FROM mdm_profiles x WHERE x.profile_identifier=h.profile_identifier AND x.source<>'layer_compiled')) AS revision_count,
      COALESCE(t.total,0) AS total, COALESCE(t.ok,0) AS ok, COALESCE(t.warn,0) AS warn, COALESCE(t.fail,0) AS fail,
      COALESCE(history.withdrawing,0) AS withdrawing, COALESCE(history.ever_assigned,0) AS ever_assigned,
      COALESCE(l.groups,0) AS layer_groups, COALESCE(l.devices,0) AS layer_devices,
      CASE WHEN $2::boolean THEN COALESCE(l.group_names,ARRAY[]::text[]) END AS group_names,
      l.group_ids, l.standing_platforms
    FROM heads h LEFT JOIN totals t USING(profile_identifier) LEFT JOIN history USING(profile_identifier)
    LEFT JOIN layer_counts l USING(profile_identifier)
    WHERE $3::uuid IS NULL OR h.id=$3
  )`
