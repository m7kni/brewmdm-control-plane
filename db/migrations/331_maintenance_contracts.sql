-- brewmdm-migration: 331
-- from-digest: 4e9208ab5691c0b1250c65258018129f7f657f0cdf753d206c0db6698074ca62
-- to-digest: 20a9c027aa16cc940e88fcddaf9ea6f234ae741481190ed7663755f6662b0bb5
-- Apply database defaults when the migration login also owns the database.
-- With separate ownership the database administrator applies them at provisioning.
DO $$
BEGIN
    IF (SELECT pg_has_role(datdba, 'USAGE') FROM pg_database WHERE datname = current_database()) THEN
        EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
    END IF;
END
$$;

-- Normalise the schema owner's pinned paths, including overloaded functions.
-- Leave extension members and ordinary caller-path functions alone.
DO $$
DECLARE
    routine regprocedure;
BEGIN
    FOR routine IN
        SELECT p.oid::regprocedure FROM pg_proc p
        LEFT JOIN LATERAL unnest(p.proconfig) config(setting) ON setting LIKE 'search_path=%'
        WHERE p.pronamespace = 'public'::regnamespace AND p.prokind = 'f'
          AND p.proowner = current_user::regrole
          AND (p.prosecdef OR setting IS NOT NULL)
          AND coalesce(setting, '') NOT LIKE '%, pg_temp'
          AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass
                          AND d.objid = p.oid AND d.deptype = 'e')
    LOOP
        EXECUTE format('ALTER FUNCTION %s SET search_path = pg_catalog, pg_temp', routine);
    END LOOP;
END
$$;
ALTER FUNCTION public.retain_brewfile_source_revision() SET search_path = pg_catalog, public, pg_temp;
REVOKE EXECUTE ON FUNCTION public.record_vetted_command_result(), public.sweep_vetted_command_runs(timestamptz,bigint) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.record_cohort_movement_batch() FROM brewmdm_receipt_maintenance;

-- Keep the original attempt as attempt one for callers that omit the number.
ALTER TABLE public.remediation_automatic_actions ADD COLUMN attempt bigint NOT NULL DEFAULT 1 CHECK (attempt > 0);
CREATE UNIQUE INDEX remediation_automatic_actions_attempt_idx
    ON public.remediation_automatic_actions (device_id, advisory_id, package_identity, attempt);
DROP INDEX public.remediation_automatic_actions_finding_idx;

ALTER TABLE public.maintenance_window_audit
    DROP CONSTRAINT maintenance_window_audit_action_check,
    DROP CONSTRAINT maintenance_window_audit_check,
    ADD CONSTRAINT maintenance_window_audit_action_check CHECK (
        action IN ('created', 'deleted', 'enabled', 'disabled', 'schedule-override')) NOT VALID,
    ADD CONSTRAINT maintenance_window_audit_check CHECK (
        (action IN ('created', 'deleted', 'enabled', 'disabled') AND window_id IS NOT NULL AND schedule_id IS NULL)
        OR (action = 'schedule-override' AND window_id IS NULL AND schedule_id IS NOT NULL)) NOT VALID;

CREATE OR REPLACE FUNCTION public.refuse_referenced_group_deletion() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM public.lock_mdm_cohort_sources();
    IF EXISTS (SELECT FROM public.mdm_package_catalogue_assignments WHERE group_id = OLD.id)
        OR EXISTS (SELECT FROM public.mdm_self_service_offers WHERE group_id = OLD.id)
        OR EXISTS (SELECT FROM public.mdm_app_config_assignments WHERE group_id = OLD.id AND removed_at IS NULL)
        OR EXISTS (SELECT FROM public.notification_subscription_groups WHERE group_id = OLD.id)
        OR EXISTS (SELECT FROM public.third_party_patcher_rollout_assignments WHERE group_id = OLD.id AND withdrawn_at IS NULL)
        OR EXISTS (
            SELECT FROM public.mdm_cohort_desired_heads h
            JOIN public.mdm_cohort_desired_revisions r ON r.id = h.revision_id
            WHERE ((r.body #> '{proposal,includeGroups}') ? OLD.id::text
                OR (r.body #> '{proposal,excludeGroups}') ? OLD.id::text)
            AND NOT EXISTS (SELECT FROM public.mdm_configuration_withdrawal_receipts w WHERE w.publication_id = h.publication_id)
        ) THEN
        RAISE EXCEPTION 'group is referenced by a configuration' USING ERRCODE = 'foreign_key_violation';
    END IF;
    RETURN OLD;
END
$$;

GRANT DELETE ON public.install_candidate_licence_evidence, public.policy_application_acknowledgements,
    public.policy_application_acknowledgement_audits, public.tap_reader_reports TO brewmdm_app;

-- The caller can request a longer retention period than the audit floor.
CREATE FUNCTION public.prune_delivered_audit_events(cutoff timestamptz, budget bigint)
RETURNS bigint LANGUAGE sql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH candidates AS MATERIALIZED (
        SELECT event.id FROM public.audit_events AS event
        WHERE event.occurred_at < least(cutoff, statement_timestamp() - 365 * interval '24 hours')
          AND NOT EXISTS (
              SELECT FROM public.outbox_events AS outbox
              WHERE outbox.payload->>'auditEventId' = event.id::text
                AND outbox.delivered_at IS NULL AND outbox.dead_lettered_at IS NULL
          )
        ORDER BY event.occurred_at, event.id LIMIT budget
    ), deleted_terminal_outbox AS (
        DELETE FROM public.outbox_events AS outbox USING candidates
        WHERE outbox.payload->>'auditEventId' = candidates.id::text
          AND (outbox.delivered_at IS NOT NULL OR outbox.dead_lettered_at IS NOT NULL)
    ), deleted AS (
        DELETE FROM public.audit_events AS event USING candidates WHERE event.id = candidates.id RETURNING 1
    )
    SELECT count(*) FROM deleted;
$$;
REVOKE ALL ON FUNCTION public.prune_delivered_audit_events(timestamptz,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.prune_delivered_audit_events(timestamptz,bigint) TO brewmdm_app;

-- Retain the export metadata and receipt after the download expires.
ALTER TABLE public.audit_export_artifacts ALTER COLUMN content DROP NOT NULL,
    ADD COLUMN cleared_at timestamptz,
    ADD CONSTRAINT audit_export_artifacts_clear_check CHECK (
        (content IS NULL) = (cleared_at IS NOT NULL) AND (cleared_at IS NULL OR cleared_at >= expires_at)) NOT VALID;
CREATE FUNCTION public.clear_expired_audit_exports(budget bigint)
RETURNS bigint LANGUAGE sql STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH expired AS (
        SELECT id FROM public.audit_export_artifacts
        WHERE expires_at <= statement_timestamp() AND content IS NOT NULL
        ORDER BY expires_at, id LIMIT budget FOR UPDATE SKIP LOCKED
    ), cleared AS (
        UPDATE public.audit_export_artifacts AS artifact SET content = NULL, cleared_at = statement_timestamp()
        FROM expired WHERE artifact.id = expired.id RETURNING 1
    )
    SELECT count(*) FROM cleared;
$$;
REVOKE ALL ON FUNCTION public.clear_expired_audit_exports(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.clear_expired_audit_exports(bigint) TO brewmdm_app;

CREATE FUNCTION public.audit_layer_causes_valid(items jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
    SELECT NOT EXISTS (
        SELECT FROM jsonb_array_elements(items) AS causes(item)
        WHERE (CASE WHEN jsonb_typeof(item) = 'object' THEN
            jsonb_typeof(item->'key') = 'string'
            AND item->>'kind' IN ('membership', 'authoring', 'priority', 'correlation', 'adapter', 'carried-forward')
            AND (item - ARRAY['key','kind','assignmentId','revision','groupId','priorityRevision',
                              'selectorRevision','targeting','adapterVersion']) = '{}'::jsonb
        ELSE false END) IS NOT TRUE
    );
$$;
REVOKE ALL ON FUNCTION public.audit_layer_causes_valid(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.audit_layer_causes_valid(jsonb) TO brewmdm_app;

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_oidc_emergency_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_oidc_emergency_check CHECK (
    CASE
        WHEN event_type NOT IN ('oidc.emergency.bootstrapped', 'oidc.emergency.signed-in', 'oidc.emergency.elevated', 'oidc.emergency.denied', 'oidc.binding.replaced') THEN true
        WHEN actor_device_id IS NOT NULL OR jsonb_typeof(data) <> 'object' THEN false
        WHEN event_type IN ('oidc.emergency.bootstrapped', 'oidc.emergency.signed-in', 'oidc.emergency.elevated') THEN
            actor_user_id IS NOT NULL AND subject_id = actor_user_id
            AND data ? 'generation' AND data - 'generation' = '{}'::jsonb
            AND jsonb_typeof(data->'generation') = 'number'
        WHEN event_type = 'oidc.emergency.denied' THEN
            (actor_user_id IS NULL OR subject_id = actor_user_id)
            AND data ? 'generation' AND data ? 'outcome' AND data - ARRAY['generation', 'outcome'] = '{}'::jsonb
            AND jsonb_typeof(data->'generation') = 'number'
            AND data->>'outcome' IN ('entitlement-missing', 'entitlement-ambiguous', 'stale-generation')
        ELSE
            actor_user_id IS NULL AND subject_id IS NOT NULL
            AND data ? 'revision' AND data ? 'generation' AND data ? 'change'
            AND data - ARRAY['revision', 'generation', 'change'] = '{}'::jsonb
            AND jsonb_typeof(data->'revision') = 'number' AND jsonb_typeof(data->'generation') = 'number'
            AND data->>'change' IN ('initialised', 'adopted', 'trust', 'selector', 'namespace')
    END IS TRUE
) NOT VALID;

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_mdm_self_service_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_self_service_check CHECK (
    CASE
        WHEN event_type NOT IN ('mdm.self-service.offer-set', 'mdm.self-service.offer-withdrawn', 'mdm.self-service.requested', 'mdm.self-service.approved', 'mdm.self-service.rejected') THEN true
        WHEN jsonb_typeof(data) <> 'object' OR data->'schemaVersion' IS DISTINCT FROM '1'::jsonb OR subject_id IS NULL THEN false
        WHEN event_type = 'mdm.self-service.requested' THEN (
            actor_user_id IS NULL AND actor_device_id IS NOT NULL
            AND data ?& ARRAY['schemaVersion','source','itemId','offerId','revisionId','localUid','approval']
            AND data - ARRAY['schemaVersion','source','itemId','offerId','revisionId','localUid','approval','deliveryId'] = '{}'::jsonb
            AND data->>'source' = 'signed-package'
            AND data->>'approval' IN ('required', 'not-required')
            AND (data ? 'deliveryId') = (data->>'approval' = 'not-required')
            AND jsonb_typeof(data->'localUid') = 'number' AND (data->>'localUid') ~ '^[1-9][0-9]{0,9}$'
            AND (jsonb_typeof(data->'itemId') = 'string' AND (data->>'itemId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' AND data->>'itemId' <> '00000000-0000-0000-0000-000000000000') AND (jsonb_typeof(data->'offerId') = 'string' AND (data->>'offerId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' AND data->>'offerId' <> '00000000-0000-0000-0000-000000000000') AND (jsonb_typeof(data->'revisionId') = 'string' AND (data->>'revisionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' AND data->>'revisionId' <> '00000000-0000-0000-0000-000000000000')
            AND (NOT (data ? 'deliveryId') OR (jsonb_typeof(data->'deliveryId') = 'string' AND (data->>'deliveryId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' AND data->>'deliveryId' <> '00000000-0000-0000-0000-000000000000')))
        ELSE (
            actor_user_id IS NOT NULL AND actor_device_id IS NULL
            AND (data ? 'sessionId') <> (data ? 'agentCredentialId')
            AND (jsonb_typeof(COALESCE(data->'sessionId', data->'agentCredentialId')) = 'string' AND (COALESCE(data->>'sessionId', data->>'agentCredentialId')) COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' AND COALESCE(data->>'sessionId', data->>'agentCredentialId') <> '00000000-0000-0000-0000-000000000000')
            AND CASE event_type
                WHEN 'mdm.self-service.offer-set' THEN
                    data ?& ARRAY['schemaVersion','offerId','groupId','versionPolicy','approval']
                    AND data - ARRAY['schemaVersion','sessionId','agentCredentialId','offerId','groupId','versionPolicy','approval','revisionId'] = '{}'::jsonb
                    AND (jsonb_typeof(data->'offerId') = 'string' AND (data->>'offerId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' AND data->>'offerId' <> '00000000-0000-0000-0000-000000000000') AND (jsonb_typeof(data->'groupId') = 'string' AND (data->>'groupId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' AND data->>'groupId' <> '00000000-0000-0000-0000-000000000000')
                    AND data->>'approval' IN ('required', 'not-required')
                    AND ((data->>'versionPolicy' = 'fixed' AND (data ? 'revisionId') AND (jsonb_typeof(data->'revisionId') = 'string' AND (data->>'revisionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' AND data->>'revisionId' <> '00000000-0000-0000-0000-000000000000'))
                        OR (data->>'versionPolicy' = 'follow-approved' AND NOT (data ? 'revisionId')))
                WHEN 'mdm.self-service.offer-withdrawn' THEN
                    data ? 'offerId'
                    AND data - ARRAY['schemaVersion','sessionId','agentCredentialId','offerId'] = '{}'::jsonb
                    AND (jsonb_typeof(data->'offerId') = 'string' AND (data->>'offerId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' AND data->>'offerId' <> '00000000-0000-0000-0000-000000000000')
                WHEN 'mdm.self-service.approved' THEN
                    data ? 'deliveryId'
                    AND data - ARRAY['schemaVersion','sessionId','agentCredentialId','deliveryId'] = '{}'::jsonb
                    AND (jsonb_typeof(data->'deliveryId') = 'string' AND (data->>'deliveryId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' AND data->>'deliveryId' <> '00000000-0000-0000-0000-000000000000')
                WHEN 'mdm.self-service.rejected' THEN
                    data - ARRAY['schemaVersion','sessionId','agentCredentialId'] = '{}'::jsonb
                ELSE false
            END)
    END IS TRUE
) NOT VALID;

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_oidc_admission_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_oidc_admission_check CHECK (
    CASE
        WHEN event_type <> 'oidc.admission.changed' THEN true
        ELSE actor_user_id IS NOT NULL AND subject_id = actor_user_id AND actor_device_id IS NULL
            AND jsonb_typeof(data) = 'object'
            AND data ?& ARRAY['jitEnabled', 'revision'] AND data - ARRAY['jitEnabled', 'revision'] = '{}'::jsonb
            AND jsonb_typeof(data -> 'jitEnabled') = 'boolean' AND jsonb_typeof(data -> 'revision') = 'number'
    END IS TRUE
) NOT VALID;

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_user_preassigned_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_user_preassigned_check CHECK (
    CASE
        WHEN event_type <> 'user.preassigned' THEN true
        ELSE actor_user_id IS NOT NULL AND subject_id IS NOT NULL AND actor_device_id IS NULL
            AND jsonb_typeof(data) = 'object'
            AND (data ? 'role') <> (data ? 'customRoleId')
            AND data - ARRAY['role', 'customRoleId'] = '{}'::jsonb
            AND (NOT (data ? 'role') OR jsonb_typeof(data -> 'role') = 'string')
            AND (NOT (data ? 'customRoleId') OR (jsonb_typeof(data -> 'customRoleId') = 'string'
                AND (data ->> 'customRoleId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'))
    END IS TRUE
) NOT VALID;

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_mdm_profile_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_profile_check CHECK (
    CASE
        WHEN event_type NOT IN ('mdm.correlation.resolved', 'mdm.layer.composer-paused', 'mdm.layer.composer-resumed',
                'mdm.layer.targeting-carried', 'mdm.layer.unit-rejected', 'mdm.profile.declarative-removal',
                'mdm.profile.filevault-saved', 'mdm.profile.generation-retired', 'mdm.profile.intent-saved',
                'mdm.profile.layer-composed', 'mdm.profile.pppc-saved', 'mdm.profile.route-reselected',
                'mdm.profile.route-selected') THEN true
        ELSE (CASE
            WHEN event_type = 'mdm.correlation.resolved' THEN
                actor_device_id IS NULL
                AND actor_user_id IS NOT NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND (data - ARRAY['schemaVersion','resolution']) = '{}'::jsonb
            WHEN event_type IN ('mdm.layer.composer-paused', 'mdm.layer.composer-resumed') THEN
                actor_device_id IS NULL
                AND actor_user_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND (data - ARRAY['schemaVersion','paused','reason']) = '{}'::jsonb
            WHEN event_type IN ('mdm.layer.targeting-carried', 'mdm.layer.unit-rejected') THEN
                actor_device_id IS NULL
                AND actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND CASE event_type
                    WHEN 'mdm.layer.targeting-carried' THEN (data - ARRAY['schemaVersion','generation']) = '{}'::jsonb
                    ELSE (data - ARRAY['schemaVersion','compileUnit','reason','detail']) = '{}'::jsonb
                END
            WHEN event_type IN ('mdm.profile.declarative-removal', 'mdm.profile.generation-retired', 'mdm.profile.route-reselected') THEN
                subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND actor_user_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'generation', 'route']
                AND (data - ARRAY['schemaVersion', 'generation', 'route']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'generation') = 'number'
                AND data->>'generation' ~ '^[1-9][0-9]{0,18}$'
                AND ((data->>'generation')::numeric) <= 9223372036854775807
                AND data->>'route' IN ('imperative', 'declarative')
            WHEN event_type = 'mdm.profile.filevault-saved' THEN
                actor_user_id IS NOT NULL
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'generation', 'route']
                AND (data - ARRAY['schemaVersion', 'generation', 'route']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND brewmdm_filevault_positive_bigint(data->'generation')
                AND data->>'route' IN ('imperative', 'declarative')
            WHEN event_type IN ('mdm.profile.intent-saved', 'mdm.profile.pppc-saved', 'mdm.profile.route-selected') THEN
                subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND actor_user_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'generation', 'route']
                AND (data - ARRAY['schemaVersion', 'generation', 'route']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'generation') = 'number'
                AND data->>'generation' ~ '^[1-9][0-9]{0,18}$'
                AND ((data->>'generation')::numeric) <= 9223372036854775807
                AND data->>'route' IN ('imperative', 'declarative')
            WHEN event_type = 'mdm.profile.layer-composed' THEN
                actor_device_id IS NULL
                AND actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND data ?& ARRAY['schemaVersion', 'generation', 'route', 'evaluationId', 'causes', 'causesTruncated',
                    'causesDigest']
                AND (data - ARRAY['schemaVersion', 'generation', 'route', 'evaluationId', 'causes', 'causesTruncated',
                    'causesDigest']) = '{}'::jsonb
                AND brewmdm_filevault_positive_bigint(data->'generation')
                AND data->>'route' IN ('imperative', 'declarative')
                AND jsonb_typeof(data->'evaluationId') = 'string'
                AND data->>'evaluationId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND CASE WHEN jsonb_typeof(data->'causes') = 'array' THEN
                    jsonb_array_length(data->'causes') <= 64 AND public.audit_layer_causes_valid(data->'causes')
                    ELSE false END
                AND jsonb_typeof(data->'causesTruncated') = 'boolean'
                AND jsonb_typeof(data->'causesDigest') = 'string'
                AND data->>'causesDigest' ~ '^[0-9a-f]{64}$'
        END) IS TRUE
    END
) NOT VALID;
