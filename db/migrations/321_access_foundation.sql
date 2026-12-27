-- brewmdm-migration: 321
-- from-digest: 42eee4ef556104907060bb3dc97f48820ef289a5edb799de51025b25e595b293
-- to-digest: 8e44824f997ae482ff82906d077d3b9f8adcae245a8504475a5bc1c2b69baf56
-- Additive storage foundation for roles and scoped access, selected API
-- token limits, and external enrolment issuer draft discard audit events.

CREATE TABLE public.access_plan (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    snapshot jsonb NOT NULL CHECK (jsonb_typeof(snapshot) = 'object'),
    confirmed_by uuid NOT NULL REFERENCES public.users (id),
    confirmed_at timestamptz NOT NULL CHECK (isfinite(confirmed_at))
);

CREATE TABLE public.access_plan_mappings (
    singleton boolean NOT NULL DEFAULT true REFERENCES public.access_plan (singleton) ON DELETE CASCADE,
    connection_id uuid NOT NULL,
    external_group_id text NOT NULL,
    limited boolean NOT NULL,
    PRIMARY KEY (connection_id, external_group_id),
    FOREIGN KEY (connection_id, external_group_id)
        REFERENCES public.scim_group_role_mappings (connection_id, external_group_id) ON DELETE CASCADE
);

CREATE TABLE public.access_plan_groups (
    connection_id uuid NOT NULL,
    external_group_id text NOT NULL,
    group_id uuid NOT NULL REFERENCES public.device_groups (id) ON DELETE CASCADE,
    PRIMARY KEY (connection_id, external_group_id, group_id),
    FOREIGN KEY (connection_id, external_group_id)
        REFERENCES public.access_plan_mappings (connection_id, external_group_id) ON DELETE CASCADE
);

CREATE INDEX access_plan_groups_reverse ON public.access_plan_groups (group_id);

CREATE VIEW public.access_before AS
SELECT u.id AS user_id,
    u.role,
    u.custom_role_id,
    u.role_source,
    u.current_role_event_id,
    (s.user_id IS NOT NULL) AS limited,
    s.set_by_user_id,
    s.set_at,
    ARRAY(SELECT g.group_id FROM public.user_device_group_scope_groups g WHERE g.user_id = s.user_id ORDER BY 1) AS groups
FROM public.users u
LEFT JOIN public.user_device_group_scopes s ON u.id = s.user_id AND u.role <> 'owner'
WHERE u.role IS NOT NULL;

CREATE VIEW public.access_matches AS
SELECT s.user_id,
    s.connection_id,
    m.external_group_id,
    m.role,
    dense_rank() OVER (
        PARTITION BY s.user_id
        ORDER BY CASE m.role WHEN 'admin' THEN 1 WHEN 'operator' THEN 2 ELSE 3 END
    ) AS precedence
FROM public.scim_identities s
JOIN public.scim_group_memberships gm
    ON gm.scim_identity_id = s.id AND gm.connection_id = s.connection_id
JOIN public.scim_group_role_mappings m
    ON m.connection_id = gm.connection_id AND m.external_group_id = gm.external_group_id;

CREATE VIEW public.access_snapshot AS
SELECT jsonb_build_object(
    'people', (
        SELECT jsonb_agg(
            (to_jsonb(b) - ARRAY['current_role_event_id', 'set_at'])
                || jsonb_build_object('set_at', b.set_at AT TIME ZONE 'UTC')
            ORDER BY b.user_id
        )
        FROM public.access_before b
        WHERE limited OR role_source = 'scim'
            OR EXISTS (SELECT FROM public.access_matches m WHERE m.user_id = b.user_id)
    ),
    'members', (
        SELECT jsonb_agg(to_jsonb(m) ORDER BY user_id, connection_id, external_group_id)
        FROM public.access_matches m
    ),
    'mappings', (
        SELECT jsonb_agg(
            (to_jsonb(m) - ARRAY['limited', 'custom_role_id', 'created_at', 'updated_at'])
                || jsonb_build_object(
                    'created_at', m.created_at AT TIME ZONE 'UTC',
                    'updated_at', m.updated_at AT TIME ZONE 'UTC'
                )
            ORDER BY connection_id, external_group_id
        )
        FROM public.scim_group_role_mappings m
    ),
    'plans', (
        SELECT jsonb_agg(to_jsonb(p) ORDER BY connection_id, external_group_id)
        FROM public.access_plan_mappings p
    ),
    'groups', (
        SELECT jsonb_agg(to_jsonb(g) ORDER BY connection_id, external_group_id, group_id)
        FROM public.access_plan_groups g
    )
) AS snapshot;

REVOKE ALL ON public.access_plan, public.access_plan_mappings, public.access_plan_groups,
    public.access_before, public.access_matches, public.access_snapshot FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.access_plan, public.access_plan_mappings, public.access_plan_groups TO brewmdm_app;
GRANT SELECT ON public.access_before, public.access_matches, public.access_snapshot TO brewmdm_app;

CREATE VIEW public.access_coverage AS
SELECT u.id AS user_id,
    u.id AS assignment_id,
    (s.user_id IS NOT NULL) AS limited,
    g.group_id
FROM public.users u
LEFT JOIN public.user_device_group_scopes s ON s.user_id = u.id AND u.role <> 'owner'
LEFT JOIN public.user_device_group_scope_groups g ON g.user_id = s.user_id
WHERE u.role IS NOT NULL AND u.state = 'active' AND u.removed_at IS NULL;

REVOKE ALL ON public.access_coverage FROM PUBLIC;
GRANT SELECT ON public.access_coverage TO brewmdm_app;

-- Scope functions keep LANGUAGE sql without SET clauses so PostgreSQL can
-- inline them into list queries.
CREATE FUNCTION public.access_rows(person uuid, ids uuid[], system_job boolean, token_groups uuid[])
RETURNS TABLE(assignment_id uuid, fleet boolean, group_id uuid) LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT a.assignment_id, NOT a.limited AND token_groups IS NULL, coalesce(t.id, a.group_id)
    FROM public.access_coverage a
    LEFT JOIN unnest(token_groups) t(id) ON NOT a.limited OR a.group_id = t.id
    WHERE system_job IS FALSE
      AND a.user_id = person
      AND a.assignment_id = ANY(ids)
      AND (token_groups IS NULL OR t.id IS NOT NULL)
      AND (NOT a.limited OR a.group_id IS NOT NULL)
    UNION ALL
    SELECT NULL::uuid, true, NULL::uuid
    WHERE system_job IS TRUE AND person IS NULL AND ids IS NULL AND token_groups IS NULL
$$;
REVOKE ALL ON FUNCTION public.access_rows(person uuid, ids uuid[], system_job boolean, token_groups uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.access_rows(person uuid, ids uuid[], system_job boolean, token_groups uuid[]) TO brewmdm_app;

CREATE FUNCTION public.access_restricted(person uuid, ids uuid[], system_job boolean, token_groups uuid[])
RETURNS boolean LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT NOT EXISTS (SELECT FROM public.access_rows(person, ids, system_job, token_groups) WHERE fleet)
$$;
REVOKE ALL ON FUNCTION public.access_restricted(person uuid, ids uuid[], system_job boolean, token_groups uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.access_restricted(person uuid, ids uuid[], system_job boolean, token_groups uuid[]) TO brewmdm_app;

CREATE FUNCTION public.access_endpoint(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid)
RETURNS boolean LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT target IS NOT NULL AND EXISTS (
        SELECT FROM public.access_rows(person, ids, system_job, token_groups) a
        WHERE fleet OR EXISTS (
            SELECT FROM public.device_groups g
            JOIN public.device_group_memberships m
                ON m.group_id = g.id AND m.revision = g.current_revision
            WHERE g.id = a.group_id AND m.endpoint_id = target
        )
    )
$$;
REVOKE ALL ON FUNCTION public.access_endpoint(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.access_endpoint(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid) TO brewmdm_app;

CREATE FUNCTION public.access_enrolment(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid)
RETURNS boolean LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT target IS NOT NULL AND (
        EXISTS (
            SELECT FROM public.access_rows(person, ids, system_job, token_groups) a
            WHERE fleet OR EXISTS (
                SELECT FROM public.device_groups g
                JOIN public.device_group_enrolment_memberships m
                    ON m.group_id = g.id AND m.revision = g.current_revision
                WHERE g.id = a.group_id AND m.enrolment_id = target
            )
        )
        OR EXISTS (
            SELECT FROM public.mdm_enrolments e
            JOIN public.mdm_agent_device_correlations c
                ON c.device_channel_id = e.device_channel_id
            WHERE e.id = target AND c.status = 'verified'
              AND public.access_endpoint(person, ids, system_job, token_groups, c.agent_device_id)
        )
    )
$$;
REVOKE ALL ON FUNCTION public.access_enrolment(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.access_enrolment(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid) TO brewmdm_app;

CREATE FUNCTION public.access_group(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid, pinned bigint)
RETURNS boolean LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT EXISTS (
        SELECT FROM public.device_groups g
        JOIN public.device_group_revisions r
            ON r.group_id = g.id AND r.revision = coalesce(pinned, g.current_revision)
        WHERE g.id = target
          AND EXISTS (
              SELECT FROM public.access_rows(person, ids, system_job, token_groups) a
              WHERE fleet OR a.group_id = target
          )
          AND NOT EXISTS (
              SELECT FROM public.device_group_memberships m
              WHERE m.group_id = g.id AND m.revision = r.revision
                AND NOT public.access_endpoint(person, ids, system_job, token_groups, m.endpoint_id)
          )
          AND NOT EXISTS (
              SELECT FROM public.device_group_enrolment_memberships m
              WHERE m.group_id = g.id AND m.revision = r.revision
                AND NOT public.access_enrolment(person, ids, system_job, token_groups, m.enrolment_id)
          )
    )
$$;
REVOKE ALL ON FUNCTION public.access_group(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid, pinned bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.access_group(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid, pinned bigint) TO brewmdm_app;

-- Widen delivery closure reasons for scope-ended, expired and offer-ended outcomes.
ALTER TABLE public.managed_script_run_requests
    DROP CONSTRAINT managed_script_run_requests_closed_reason_check,
    ADD CONSTRAINT managed_script_run_requests_closed_reason_check
        CHECK (closed_reason IN ('answered', 'approval-ended', 'archived', 'requester-ended', 'scope-ended', 'expired'));

ALTER TABLE public.mdm_package_catalogue_mac_requests
    DROP CONSTRAINT mdm_package_catalogue_mac_requests_closed_reason_check,
    ADD CONSTRAINT mdm_package_catalogue_mac_requests_closed_reason_check
        CHECK (closed_reason IN ('done', 'script-failed', 'not-installed', 'still-installed', 'changed', 'expired', 'credential-ended', 'scope-ended', 'offer-ended'));

-- Additive selected-action API token limits (unused until selected API tokens ship).
CREATE TABLE public.access_token_limits (
    token_id uuid PRIMARY KEY REFERENCES public.api_tokens (id) ON DELETE CASCADE,
    limited boolean NOT NULL
);

CREATE TABLE public.access_token_actions (
    token_id uuid NOT NULL REFERENCES public.access_token_limits (token_id) ON DELETE CASCADE,
    action text NOT NULL CHECK (action IN ('fleet:read', 'policy:read', 'vulnerabilities:read', 'scripts:read', 'scripts:run', 'packages:read', 'packages:install')),
    PRIMARY KEY (token_id, action)
);

CREATE TABLE public.access_token_groups (
    token_id uuid NOT NULL REFERENCES public.access_token_limits (token_id) ON DELETE CASCADE,
    group_id uuid NOT NULL REFERENCES public.device_groups (id) ON DELETE CASCADE,
    PRIMARY KEY (token_id, group_id)
);

CREATE INDEX access_token_group_refs ON public.access_token_groups (group_id, token_id);

REVOKE ALL ON public.access_token_limits, public.access_token_actions, public.access_token_groups FROM PUBLIC;
GRANT SELECT, INSERT ON public.access_token_limits, public.access_token_actions, public.access_token_groups TO brewmdm_app;

-- Register audit event types and shape constraints for access decisions and
-- external enrolment issuer draft discard.
INSERT INTO public.audit_event_types (event_type) VALUES
    ('access.delivery.decision'),
    ('access.plan.confirmed'),
    ('access.release.gains'),
    ('mdm.enrolment-issuer.discarded');

ALTER TABLE public.audit_events ADD CONSTRAINT access_decision_shape CHECK ((CASE event_type
    WHEN 'access.plan.confirmed' THEN actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NULL AND data = '{}'::jsonb
    WHEN 'access.release.gains' THEN actor_user_id IS NULL AND actor_device_id IS NULL AND subject_id IS NULL
        AND jsonb_typeof(data) = 'object'
        AND data->>'release' IN ('09', '10') AND jsonb_typeof(data->'gains') = 'array' AND data - ARRAY['release', 'gains'] = '{}'::jsonb
    WHEN 'access.delivery.decision' THEN subject_id IS NOT NULL AND actor_device_id IS NULL
        AND jsonb_typeof(data) = 'object'
        AND data ?& ARRAY['target', 'assignment', 'approval', 'tokenUse', 'reason']
        AND data - ARRAY['target', 'assignment', 'approval', 'tokenUse', 'reason'] = '{}'::jsonb
        AND jsonb_typeof(data->'target') = 'string'
        AND (actor_user_id IS NOT NULL OR data->'assignment' = 'null'::jsonb)
        AND data->>'reason' IN ('allowed', 'scope-ended', 'credential-ended', 'requester-ended', 'approval-ended', 'archived', 'expired', 'offer-ended')
    ELSE true END) IS TRUE) NOT VALID;

ALTER TABLE public.audit_events
    DROP CONSTRAINT audit_events_mdm_enrolment_issuer_check,
    ADD CONSTRAINT audit_events_mdm_enrolment_issuer_check CHECK (
        CASE WHEN event_type NOT IN (
            'mdm.enrolment-issuer.saved',
            'mdm.enrolment-issuer.activated',
            'mdm.enrolment-issuer.retired',
            'mdm.enrolment-issuer.discarded'
        ) THEN true ELSE (
            actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
            AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
            AND data->>'issuerId' = subject_id::text
            AND jsonb_typeof(data->'urlHost') = 'string' AND char_length(data->>'urlHost') BETWEEN 1 AND 2048
            AND data->>'trustAnchorSha256' ~ '^[0-9a-f]{64}$'
            AND (NOT data ? 'previousIssuerId' OR (event_type = 'mdm.enrolment-issuer.activated'
                AND data->>'previousIssuerId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'))
            AND data - ARRAY['schemaVersion', 'issuerId', 'urlHost', 'trustAnchorSha256', 'previousIssuerId'] = '{}'::jsonb
        ) IS TRUE END
    ) NOT VALID;
