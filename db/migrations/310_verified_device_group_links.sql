-- brewmdm-migration: 310
-- from-digest: 26174a43a4c8bc19ea14329956adf72df9d4fb2ce788216b1eeed2f1d9593b24
-- to-digest: 6b7667eae99a98ca9418f52ffb7523c9a645ef45d232a05b12f3a20cc9fa0516
-- Only confirmed links carry endpoint group membership to a device enrolment.

CREATE OR REPLACE FUNCTION mdm_profile_matches_excluded_group(target uuid, exclusions uuid[]) RETURNS boolean
LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM device_groups g
        JOIN device_group_enrolment_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
        WHERE g.id=ANY(exclusions) AND m.enrolment_id=target
    ) OR EXISTS (
        SELECT 1 FROM mdm_enrolments e
        JOIN mdm_agent_device_correlations c ON c.device_channel_id=e.device_channel_id AND c.status = 'verified'
        JOIN device_group_memberships m ON m.endpoint_id=c.agent_device_id
        JOIN device_groups g ON g.id=m.group_id AND g.current_revision=m.revision
        WHERE e.id=target AND g.id=ANY(exclusions)
    );
$$;

CREATE OR REPLACE FUNCTION device_scope_admits_enrolment(p_user uuid, p_enrolment uuid) RETURNS boolean
LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT NOT device_scope_restricts(p_user) OR EXISTS (
        SELECT 1
        FROM user_device_group_scope_groups AS scoped
        JOIN device_groups AS scope_group ON scope_group.id = scoped.group_id
        JOIN device_group_enrolment_memberships AS member
          ON member.group_id = scope_group.id AND member.revision = scope_group.current_revision
        WHERE scoped.user_id = p_user AND member.enrolment_id = p_enrolment
    ) OR EXISTS (
        SELECT 1
        FROM mdm_enrolments AS enrolment
        JOIN mdm_agent_device_correlations AS correlation
          ON correlation.device_channel_id = enrolment.device_channel_id
         AND correlation.status = 'verified'
        JOIN user_device_group_scope_groups AS scoped ON scoped.user_id = p_user
        JOIN device_groups AS scope_group ON scope_group.id = scoped.group_id
        JOIN device_group_memberships AS member
          ON member.group_id = scope_group.id AND member.revision = scope_group.current_revision
         AND member.endpoint_id = correlation.agent_device_id
        WHERE enrolment.id = p_enrolment)
$$;

CREATE OR REPLACE FUNCTION public.advisory_risk_scope_matches(scope_kind text, scope_identity text, scope_group uuid,
    endpoint uuid, finding_kind text, finding_tap text, finding_token text, as_of timestamptz)
RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, public AS $$
    SELECT (scope_kind IS NULL OR (scope_kind = finding_kind AND scope_identity =
        CASE WHEN finding_tap = '' THEN finding_token ELSE finding_tap || '/' || finding_token END))
        AND (scope_group IS NULL OR EXISTS (
            WITH revision AS (
                SELECT revision FROM public.device_group_revisions
                WHERE group_id = scope_group AND created_at <= as_of ORDER BY revision DESC LIMIT 1
            )
            SELECT 1 FROM public.device_group_memberships member, revision
            WHERE member.group_id = scope_group AND member.revision = revision.revision
              AND (member.endpoint_id = endpoint
                   OR (finding_kind = 'mdm-app' AND member.endpoint_id = (
                        SELECT c.agent_device_id FROM public.mdm_enrolments e
                        JOIN public.mdm_agent_device_correlations c ON c.device_channel_id = e.device_channel_id
                        WHERE e.id = endpoint AND c.status = 'verified')))
            UNION ALL
            SELECT 1 FROM public.device_group_enrolment_memberships member, revision
            WHERE finding_kind = 'mdm-app' AND member.group_id = scope_group
              AND member.revision = revision.revision AND member.enrolment_id = endpoint
        ));
$$;
