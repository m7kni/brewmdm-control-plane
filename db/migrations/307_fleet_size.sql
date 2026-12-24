-- brewmdm-migration: 307
-- from-digest: a4eb2576f63aee864bcabeb5664df8e1deece314b24696a97b82d9e1421cc654
-- to-digest: fa0e10b50fd9b3cb036aa97d6ed2080b5c5f71ddd7988fea7a3aae93722c004d
-- #4806: running totals for each stage, so that a finished device adds one to a
-- number instead of counting the whole stage again. An open target is queued,
-- offered, acknowledged or running. A cancelled one is neither open nor finished.
-- A device that finishes now would be missing from a count that starts now, so wait
-- for the open changes and hold new ones until this step ends.
LOCK TABLE public.operation_targets, public.operation_campaign_children IN SHARE ROW EXCLUSIVE MODE;
ALTER TABLE public.operation_campaign_stages
    ADD COLUMN open_targets bigint NOT NULL DEFAULT 0,
    ADD COLUMN finished_targets bigint NOT NULL DEFAULT 0,
    ADD COLUMN failed_targets bigint NOT NULL DEFAULT 0,
    ADD CONSTRAINT operation_campaign_stages_totals_check
    CHECK (open_targets >= 0 AND failed_targets >= 0 AND finished_targets >= failed_targets);
GRANT UPDATE (open_targets, finished_targets, failed_targets) ON public.operation_campaign_stages TO brewmdm_app;

-- A child operation joins its stage with its targets already stored.
CREATE FUNCTION public.add_operation_campaign_child_totals() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE public.operation_campaign_stages AS stage
       SET open_targets = stage.open_targets + child.open,
           finished_targets = stage.finished_targets + child.finished,
           failed_targets = stage.failed_targets + child.failed
      FROM (
          SELECT count(*) FILTER (WHERE state IN ('queued', 'offered', 'acknowledged', 'running')) AS open,
                 count(*) FILTER (WHERE state IN ('succeeded', 'failed', 'expired', 'target-authority-revoked')) AS finished,
                 count(*) FILTER (WHERE state IN ('failed', 'expired', 'target-authority-revoked')) AS failed
            FROM public.operation_targets
           WHERE operation_id = NEW.operation_id
      ) AS child
     WHERE stage.campaign_id = NEW.campaign_id AND stage.stage_number = NEW.stage_number;
    RETURN NEW;
END;
$$;
CREATE TRIGGER operation_campaign_child_totals AFTER INSERT ON public.operation_campaign_children
    FOR EACH ROW EXECUTE FUNCTION public.add_operation_campaign_child_totals();

-- As in 85, with the totals in place of the counts. The campaign row is locked
-- first, as before, so two devices that finish together take turns.
CREATE OR REPLACE FUNCTION public.reconcile_operation_campaign_after_target_terminal()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    open_states constant text[] := ARRAY['queued', 'offered', 'acknowledged', 'running'];
    failed_states constant text[] := ARRAY['failed', 'expired', 'target-authority-revoked'];
    finished_states constant text[] := failed_states || 'succeeded'::text;
    owning_campaign uuid;
    owning_stage bigint;
    campaign_state text;
    campaign_current_stage bigint;
    campaign_stage_count bigint;
    halt_ratio bigint;
    ratio_denominator bigint;
    failure_count bigint;
    eligible_terminal_count bigint;
    active_count bigint;
BEGIN
    IF OLD.state = NEW.state OR (OLD.state = ANY (open_states) AND NEW.state = ANY (open_states)) THEN
        RETURN NEW;
    END IF;

    SELECT child.campaign_id, child.stage_number
      INTO owning_campaign, owning_stage
      FROM public.operation_campaign_children AS child
     WHERE child.operation_id = NEW.operation_id;
    IF NOT FOUND THEN
        RETURN NEW;
    END IF;

    SELECT state, current_stage, stage_count,
           automatic_halt_failure_ratio_basis_points,
           staged_ratio_basis_points_denominator
      INTO campaign_state, campaign_current_stage, campaign_stage_count,
           halt_ratio, ratio_denominator
      FROM public.operation_campaigns
     WHERE id = owning_campaign
     FOR UPDATE;

    UPDATE public.operation_campaign_stages
       SET open_targets = open_targets
               + (NEW.state = ANY (open_states))::integer - (OLD.state = ANY (open_states))::integer,
           finished_targets = finished_targets
               + (NEW.state = ANY (finished_states))::integer - (OLD.state = ANY (finished_states))::integer,
           failed_targets = failed_targets
               + (NEW.state = ANY (failed_states))::integer - (OLD.state = ANY (failed_states))::integer
     WHERE campaign_id = owning_campaign AND stage_number = owning_stage
    RETURNING failed_targets, finished_targets, open_targets
      INTO failure_count, eligible_terminal_count, active_count;

    IF NEW.state = ANY (open_states) OR campaign_state <> 'active' OR owning_stage <> campaign_current_stage THEN
        RETURN NEW;
    END IF;

    IF eligible_terminal_count > 0
       AND failure_count * ratio_denominator >= eligible_terminal_count * halt_ratio THEN
        UPDATE public.operation_campaigns
           SET state = 'halted', updated_at = clock_timestamp()
         WHERE id = owning_campaign AND state = 'active';
    ELSIF active_count = 0 THEN
        UPDATE public.operation_campaigns
           SET state = CASE
                   WHEN campaign_current_stage = campaign_stage_count THEN 'completed'
                   ELSE 'awaiting-promotion'
               END,
               updated_at = clock_timestamp()
         WHERE id = owning_campaign AND state = 'active';
    END IF;
    RETURN NEW;
END;
$$;

UPDATE public.operation_campaign_stages AS stage
   SET open_targets = counted.open, finished_targets = counted.finished, failed_targets = counted.failed
  FROM (
      SELECT child.campaign_id, child.stage_number,
             count(*) FILTER (WHERE target.state IN ('queued', 'offered', 'acknowledged', 'running')) AS open,
             count(*) FILTER (WHERE target.state IN ('succeeded', 'failed', 'expired', 'target-authority-revoked')) AS finished,
             count(*) FILTER (WHERE target.state IN ('failed', 'expired', 'target-authority-revoked')) AS failed
        FROM public.operation_campaign_children AS child
        JOIN public.operation_targets AS target ON target.operation_id = child.operation_id
       GROUP BY child.campaign_id, child.stage_number
  ) AS counted
 WHERE stage.campaign_id = counted.campaign_id AND stage.stage_number = counted.stage_number;


-- #4803: a schedule for more devices than one operation may name starts a campaign
-- with one stage. Exactly one of operation_id and campaign_id names what a
-- materialized schedule started.
ALTER TABLE public.operation_schedules
    ADD COLUMN campaign_id uuid,
    DROP CONSTRAINT operation_schedules_check2,
    ADD CONSTRAINT operation_schedules_started_check
    CHECK (num_nonnulls(operation_id, campaign_id) = CASE WHEN state = 'materialized' THEN 1 ELSE 0 END);
ALTER TABLE public.operation_schedule_materialization_receipts
    ADD COLUMN campaign_id uuid,
    DROP CONSTRAINT operation_schedule_materialization_receipts_check,
    ADD CONSTRAINT operation_schedule_materialization_receipts_started_check
    CHECK (num_nonnulls(operation_id, campaign_id) = CASE WHEN outcome = 'materialized' THEN 1 ELSE 0 END);
GRANT UPDATE (campaign_id) ON public.operation_schedules TO brewmdm_app;

-- A schedule may upgrade a cask, so its campaign keeps the same choice.
ALTER TABLE public.operation_campaigns
    ADD COLUMN cask_upgrade_policy text,
    DROP CONSTRAINT operation_campaigns_check3,
    ADD CONSTRAINT operation_campaigns_cask_upgrade_policy_check CHECK (
        (command_kind = 'homebrew-upgrade' AND package_kind = 'cask'
            AND cask_upgrade_policy IS NOT NULL
            AND cask_upgrade_policy IN ('skip-self-updating', 'include-self-updating'))
        OR
        (((package_kind = 'formula' AND command_kind IN ('homebrew-install', 'homebrew-upgrade'))
            OR command_kind = 'homebrew-uninstall')
            AND cask_upgrade_policy IS NULL)
    );

-- The audit event of the schedule names the operation or the campaign.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_operation_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_operation_check CHECK (
    CASE
        WHEN event_type NOT IN ('operation.cancelled', 'operation.created', 'operation.schedule.cancelled', 'operation.schedule.created',
                'operation.schedule.expired', 'operation.schedule.failed', 'operation.schedule.materialized',
                'operation.target.dead-lettered', 'operation.target.terminal') THEN true
        ELSE (CASE
            WHEN event_type IN ('operation.cancelled', 'operation.schedule.cancelled', 'operation.schedule.created') THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND data = '{}'::jsonb
            WHEN event_type = 'operation.created' THEN
                subject_id IS NOT NULL
                AND ((actor_user_id IS NOT NULL AND actor_device_id IS NULL)
                    OR (actor_user_id IS NULL AND actor_device_id IS NOT NULL))
                AND data = '{}'::jsonb
            WHEN event_type = 'operation.schedule.expired' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ? 'reason'
                AND (data - 'reason') = '{}'::jsonb
                AND jsonb_typeof(data->'reason') = 'string'
                AND data->>'reason' = 'window-expired'
            WHEN event_type = 'operation.schedule.failed' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ? 'reason'
                AND (data - 'reason') = '{}'::jsonb
                AND jsonb_typeof(data->'reason') = 'string'
                AND data->>'reason' IN ('creator-authority-unavailable', 'materialization-conflict')
            WHEN event_type = 'operation.schedule.materialized' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND (data ? 'operationId') <> (data ? 'campaignId')
                AND (data - ARRAY['operationId', 'campaignId']) = '{}'::jsonb
                AND jsonb_typeof(COALESCE(data->'operationId', data->'campaignId')) = 'string'
                AND ((COALESCE(data->>'operationId', data->>'campaignId')::uuid)::text) = COALESCE(data->>'operationId', data->>'campaignId')
            WHEN event_type = 'operation.target.dead-lettered' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['operationId', 'deliveryAttemptId', 'terminalDisposition']
                AND (data - ARRAY['operationId', 'deliveryAttemptId', 'terminalDisposition']) = '{}'::jsonb
                AND jsonb_typeof(data->'operationId') = 'string'
                AND (((data->>'operationId')::uuid)::text) = (data->>'operationId')
                AND jsonb_typeof(data->'deliveryAttemptId') = 'string'
                AND (((data->>'deliveryAttemptId')::uuid)::text) = (data->>'deliveryAttemptId')
                AND jsonb_typeof(data->'terminalDisposition') = 'string'
                AND data->>'terminalDisposition' = 'attempts-exhausted'
            WHEN event_type = 'operation.target.terminal' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['operationId', 'targetState', 'terminalDisposition']
                AND (data - ARRAY['operationId', 'targetState', 'terminalDisposition']) = '{}'::jsonb
                AND jsonb_typeof(data->'operationId') = 'string'
                AND (((data->>'operationId')::uuid)::text) = (data->>'operationId')
                AND jsonb_typeof(data->'targetState') = 'string'
                AND data->>'targetState' IN ('cancelled', 'expired', 'succeeded', 'failed', 'target-authority-revoked')
                AND jsonb_typeof(data->'terminalDisposition') = 'string'
                AND data->>'terminalDisposition' IN ('attempts-exhausted', 'authority-revoked',
                    'authority-revoked-postcondition-unavailable', 'cancelled', 'expired', 'failed', 'lease-lost',
                    'policy-changed', 'policy-unavailable', 'succeeded')
        END) IS TRUE
    END
) NOT VALID;


-- #4804: a group kept every member again for every revision, so one device that
-- joined a group of 15,000 stored 15,001 rows. Now a member has one row from the
-- revision that added it until the revision that removed it.
-- Nothing may join or leave a group between the copy and the switch.
-- An enrolment writes its device before its group, so the locks follow that order.
LOCK TABLE public.managed_endpoints, public.mdm_enrolments IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE public.device_group_revisions, public.device_group_memberships, public.device_group_enrolment_memberships IN ACCESS EXCLUSIVE MODE;
CREATE TABLE public.device_group_membership_spans (
    group_id uuid NOT NULL,
    endpoint_id uuid NOT NULL REFERENCES public.managed_endpoints (id),
    added_revision bigint NOT NULL,
    -- The first revision without the member. The greatest bigint means none yet.
    removed_revision bigint NOT NULL DEFAULT 9223372036854775807,
    PRIMARY KEY (group_id, endpoint_id, added_revision),
    CHECK (removed_revision > added_revision),
    FOREIGN KEY (group_id, added_revision)
        REFERENCES public.device_group_revisions (group_id, revision)
);
CREATE TABLE public.device_group_enrolment_membership_spans (
    group_id uuid NOT NULL,
    enrolment_id uuid NOT NULL REFERENCES public.mdm_enrolments (id),
    added_revision bigint NOT NULL,
    -- The first revision without the member. The greatest bigint means none yet.
    removed_revision bigint NOT NULL DEFAULT 9223372036854775807,
    PRIMARY KEY (group_id, enrolment_id, added_revision),
    CHECK (removed_revision > added_revision),
    FOREIGN KEY (group_id, added_revision)
        REFERENCES public.device_group_revisions (group_id, revision) ON DELETE CASCADE
);
-- One span for each unbroken run of revisions. It ends at the revision after the
-- run, or stays open when the run reaches the newest one.
INSERT INTO public.device_group_membership_spans (group_id, endpoint_id, added_revision, removed_revision)
SELECT member.group_id, member.endpoint_id, min(member.revision),
    CASE WHEN bool_or(numbered.following IS NULL) THEN 9223372036854775807 ELSE max(numbered.following) END
FROM (
    SELECT group_id, endpoint_id, revision, row_number() OVER (PARTITION BY group_id, endpoint_id ORDER BY revision) AS nth
    FROM public.device_group_memberships
) AS member
JOIN (
    SELECT group_id, revision, row_number() OVER (PARTITION BY group_id ORDER BY revision) AS nth,
        lead(revision) OVER (PARTITION BY group_id ORDER BY revision) AS following
    FROM public.device_group_revisions
) AS numbered USING (group_id, revision)
GROUP BY member.group_id, member.endpoint_id, numbered.nth - member.nth;
INSERT INTO public.device_group_enrolment_membership_spans (group_id, enrolment_id, added_revision, removed_revision)
SELECT member.group_id, member.enrolment_id, min(member.revision),
    CASE WHEN bool_or(numbered.following IS NULL) THEN 9223372036854775807 ELSE max(numbered.following) END
FROM (
    SELECT group_id, enrolment_id, revision, row_number() OVER (PARTITION BY group_id, enrolment_id ORDER BY revision) AS nth
    FROM public.device_group_enrolment_memberships
) AS member
JOIN (
    SELECT group_id, revision, row_number() OVER (PARTITION BY group_id ORDER BY revision) AS nth,
        lead(revision) OVER (PARTITION BY group_id ORDER BY revision) AS following
    FROM public.device_group_revisions
) AS numbered USING (group_id, revision)
GROUP BY member.group_id, member.enrolment_id, numbered.nth - member.nth;
CREATE UNIQUE INDEX device_group_membership_spans_current_idx ON public.device_group_membership_spans (group_id, endpoint_id) WHERE removed_revision = 9223372036854775807;
CREATE INDEX device_group_membership_spans_revision_idx ON public.device_group_membership_spans (group_id, removed_revision, added_revision, endpoint_id);
CREATE INDEX device_group_membership_spans_member_idx ON public.device_group_membership_spans (endpoint_id, group_id, added_revision, removed_revision);
CREATE UNIQUE INDEX device_group_enrolment_membership_spans_current_idx ON public.device_group_enrolment_membership_spans (group_id, enrolment_id) WHERE removed_revision = 9223372036854775807;
CREATE INDEX device_group_enrolment_membership_spans_revision_idx ON public.device_group_enrolment_membership_spans (group_id, removed_revision, added_revision, enrolment_id);
CREATE INDEX device_group_enrolment_membership_spans_member_idx ON public.device_group_enrolment_membership_spans (enrolment_id, group_id, added_revision, removed_revision);
ANALYZE public.device_group_membership_spans, public.device_group_enrolment_membership_spans;
-- Every stored revision must read back exactly as it was before the rows go.
DO $compare$
BEGIN
    IF EXISTS (
        SELECT 1 FROM public.device_group_memberships AS stored
        FULL JOIN (
            SELECT span.group_id, revision.revision, span.endpoint_id
            FROM public.device_group_membership_spans AS span
            JOIN public.device_group_revisions AS revision ON revision.group_id = span.group_id
                AND revision.revision >= span.added_revision AND revision.revision < span.removed_revision
        ) AS folded USING (group_id, revision, endpoint_id)
        WHERE stored.group_id IS NULL OR folded.group_id IS NULL
    ) THEN
        RAISE EXCEPTION 'the spans of device_group_memberships differ from its rows';
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.device_group_enrolment_memberships AS stored
        FULL JOIN (
            SELECT span.group_id, revision.revision, span.enrolment_id
            FROM public.device_group_enrolment_membership_spans AS span
            JOIN public.device_group_revisions AS revision ON revision.group_id = span.group_id
                AND revision.revision >= span.added_revision AND revision.revision < span.removed_revision
        ) AS folded USING (group_id, revision, enrolment_id)
        WHERE stored.group_id IS NULL OR folded.group_id IS NULL
    ) THEN
        RAISE EXCEPTION 'the spans of device_group_enrolment_memberships differ from its rows';
    END IF;
END
$compare$;
-- A server from before this step writes no spans. It cannot name the previous
-- revision either, so the database refuses its revision before a member is lost.
-- Stored revisions keep NULL: the check holds for new ones only.
ALTER TABLE public.device_group_revisions
    ADD COLUMN previous_revision bigint,
    ADD CONSTRAINT device_group_revisions_previous_revision_check
    CHECK (previous_revision IS NOT DISTINCT FROM NULLIF(revision - 1, 0)) NOT VALID;
DROP TABLE public.device_group_memberships, public.device_group_enrolment_memberships;
-- Readers keep the two names. The views run with the rights of the caller.
CREATE VIEW public.device_group_memberships WITH (security_invoker = true) AS
SELECT span.group_id, revision.revision, span.endpoint_id
FROM public.device_group_membership_spans AS span
JOIN public.device_group_revisions AS revision
    ON revision.group_id = span.group_id
    AND revision.revision >= span.added_revision AND revision.revision < span.removed_revision;
CREATE VIEW public.device_group_enrolment_memberships WITH (security_invoker = true) AS
SELECT span.group_id, revision.revision, span.enrolment_id
FROM public.device_group_enrolment_membership_spans AS span
JOIN public.device_group_revisions AS revision
    ON revision.group_id = span.group_id
    AND revision.revision >= span.added_revision AND revision.revision < span.removed_revision;
REVOKE ALL ON public.device_group_membership_spans, public.device_group_enrolment_membership_spans,
    public.device_group_memberships, public.device_group_enrolment_memberships FROM PUBLIC;
GRANT SELECT, INSERT ON public.device_group_membership_spans, public.device_group_enrolment_membership_spans TO brewmdm_app;
GRANT SELECT ON public.device_group_memberships, public.device_group_enrolment_memberships TO brewmdm_app;

-- The server adds members itself. It may end a span only here, and only at the
-- newest revision of a group, so that it cannot change an earlier one.
CREATE FUNCTION public.end_device_group_memberships(p_group uuid, p_revision bigint, p_endpoints uuid[], p_enrolments uuid[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
BEGIN
    IF p_revision IS DISTINCT FROM (SELECT max(revision) FROM public.device_group_revisions WHERE group_id = p_group) THEN
        RAISE EXCEPTION 'only the newest revision of a group may end a membership' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    UPDATE public.device_group_membership_spans AS span SET removed_revision = p_revision
    WHERE span.group_id = p_group AND span.removed_revision = 9223372036854775807 AND span.added_revision < p_revision
      AND NOT EXISTS (SELECT 1 FROM unnest(p_endpoints) AS kept (id) WHERE kept.id = span.endpoint_id);
    UPDATE public.device_group_enrolment_membership_spans AS span SET removed_revision = p_revision
    WHERE span.group_id = p_group AND span.removed_revision = 9223372036854775807 AND span.added_revision < p_revision
      AND NOT EXISTS (SELECT 1 FROM unnest(p_enrolments) AS kept (id) WHERE kept.id = span.enrolment_id);
END;
$$;
REVOKE ALL ON FUNCTION public.end_device_group_memberships(uuid, bigint, uuid[], uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.end_device_group_memberships(uuid, bigint, uuid[], uuid[]) TO brewmdm_app;

-- The cohort fence watches the table that now holds the memberships.
INSERT INTO public.mdm_cohort_source_registry (source_name, key_columns)
VALUES ('device_group_membership_spans', ARRAY['group_id', 'endpoint_id', 'added_revision']);
UPDATE public.mdm_cohort_source_movements SET source_name = 'device_group_membership_spans' WHERE source_name = 'device_group_memberships';
DELETE FROM public.mdm_cohort_source_registry WHERE source_name = 'device_group_memberships';
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON public.device_group_membership_spans FOR EACH ROW EXECUTE FUNCTION public.record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON public.device_group_membership_spans FOR EACH STATEMENT EXECUTE FUNCTION public.refuse_mdm_cohort_receipt_mutation();
CREATE OR REPLACE FUNCTION public.lock_mdm_cohort_sources() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
 LOCK TABLE public.advisory_findings,public.advisory_package_assessments,public.advisory_refreshes,public.custom_attribute_admin_values,public.custom_attribute_definition_sets,public.custom_attribute_reports,public.custom_attribute_scripts,public.custom_attribute_values,public.device_custodian_assignments,public.device_details,public.device_fact_heads,public.device_fact_observations,public.device_group_membership_spans,public.device_group_revisions,public.device_group_rules,public.device_groups,public.device_homebrew_compliance_state,public.device_homebrew_inventory_current_packages,public.device_homebrew_inventory_heads,public.device_operator_note_entries,public.device_operator_note_revisions,public.endpoint_liveness_runtime_policy,public.external_device_metadata_correlations,public.external_device_metadata_provider_configurations,public.external_device_metadata_records,public.external_device_metadata_snapshots,public.external_device_metadata_sync_runs,public.managed_endpoints,public.mdm_ade_assignment_completions,public.mdm_ade_assignment_intents,public.mdm_ade_bridge_admissions,public.mdm_ade_bridge_assignment_receipts,public.mdm_ade_bridge_authentications,public.mdm_ade_bridge_events,public.mdm_ade_bridge_observations,public.mdm_ade_bridge_readbacks,public.mdm_ade_bridge_renewals,public.mdm_ade_device_operations,public.mdm_ade_devices,public.mdm_ade_enrolment_bridges,public.mdm_ade_onboarding_attempts,public.mdm_ade_onboarding_candidates,public.mdm_ade_onboarding_head,public.mdm_ade_onboarding_key_custody,public.mdm_ade_onboarding_records,public.mdm_ade_profile_assignments,public.mdm_ade_profile_provenance,public.mdm_ade_profiles,public.mdm_ade_sync_attempts,public.mdm_ade_sync_receipts,public.mdm_ade_sync_state,public.mdm_ade_token_custody,public.mdm_agent_device_correlations,public.mdm_agent_package_deliveries,public.mdm_app_management_ownership,public.mdm_apps_books_assignments,public.mdm_apps_books_custody_events,public.mdm_apps_books_custody_heads,public.mdm_apps_books_custody_records,public.mdm_apps_books_job_assignments,public.mdm_apps_books_jobs,public.mdm_apps_books_notifications,public.mdm_apps_books_units,public.mdm_apps_books_webhook_auth_receipts,public.mdm_apps_books_webhook_eligibility,public.mdm_apps_books_webhook_endpoints,public.mdm_bootstrap_token_alarms,public.mdm_bootstrap_token_watches,public.mdm_certificate_auth_associations,public.mdm_cohort_desired_heads,public.mdm_cohort_desired_revisions,public.mdm_cohort_native_receipts,public.mdm_cohort_outbox,public.mdm_cohort_profile_roles,public.mdm_cohort_target_heads,public.mdm_command_queue_alarms,public.mdm_command_result_history,public.mdm_command_results,public.mdm_commands,public.mdm_correlation_resolutions,public.mdm_declaration_assets,public.mdm_declaration_assignments,public.mdm_declaration_operator_receipts,public.mdm_declaration_revisions,public.mdm_declaration_status_facts,public.mdm_declaration_status_ingest,public.mdm_declaration_status_reports,public.mdm_declarations,public.mdm_device_channel_reinstatements,public.mdm_device_escrow,public.mdm_device_locations,public.mdm_device_os_observations,public.mdm_devices,public.mdm_enrolment_declaration_manifests,public.mdm_enrolment_declarative_state,public.mdm_enrolment_device_facts,public.mdm_enrolment_queue,public.mdm_enrolment_retirement_receipts,public.mdm_enrolments,public.mdm_enterprise_application_deliveries,public.mdm_filevault_escrow_keys,public.mdm_filevault_prk_escrow,public.mdm_filevault_rotations,public.mdm_filevault_status,public.mdm_instance_credentials,public.mdm_inventory_facts,public.mdm_issued_access_rights,public.mdm_issued_access_rights_archive,public.mdm_issued_profile_identities,public.mdm_issued_profile_rights,public.mdm_layer_assignment_revisions,public.mdm_layer_assignments,public.mdm_layer_conflicts,public.mdm_layer_control,public.mdm_layer_control_receipts,public.mdm_layer_device_state,public.mdm_layer_enrolment_citations,public.mdm_layer_evaluations,public.mdm_layer_generation_entries,public.mdm_layer_group_priorities,public.mdm_layer_group_priority_revisions,public.mdm_layer_triggers,public.mdm_layer_units,public.mdm_migration_wave_devices,public.mdm_profile_assignments,public.mdm_profile_command_ownership,public.mdm_profile_deliveries,public.mdm_profile_delivery_receipts,public.mdm_profile_document_payload_owners,public.mdm_profile_document_payloads,public.mdm_profile_document_profile_owners,public.mdm_profile_document_revisions,public.mdm_profile_documents,public.mdm_profile_intent_receipts,public.mdm_profile_issuance_receipts,public.mdm_profile_manifest_witnesses,public.mdm_profile_removal_receipts,public.mdm_profile_route_actions,public.mdm_profile_route_audit,public.mdm_profiles,public.mdm_push_custody,public.mdm_push_dispatch,public.mdm_push_onboarding_sessions,public.mdm_remote_operation_receipts,public.mdm_retired_device_channels,public.mdm_retired_profile_lineages,public.mdm_retirement_enrolments,public.mdm_retirement_identities,public.mdm_return_to_service_plans,public.mdm_return_to_service_wifi,public.mdm_rts_successor_handoffs,public.mdm_scep_challenges,public.mdm_scep_identities,public.mdm_sealed_command_bodies,public.mdm_software_update_catalogue_snapshots,public.mdm_software_update_catalogue_state,public.mdm_update_latest_group_links,public.mdm_update_latest_group_resolutions,public.mdm_update_latest_intents,public.mdm_users,public.policy_device_heads,public.posture_rule_result_states,public.posture_verdict_states IN SHARE MODE NOWAIT;
END;
$$;

CREATE OR REPLACE FUNCTION public.fleet_config_delete_resource(target_class text, target_id uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
BEGIN
    IF target_class = 'brewfile' THEN
        -- A Brewfile compiled into the live fleet head, or into the latest
        -- scoped activation for its group or device, still governs devices.
        IF EXISTS (
            SELECT 1 FROM public.brewfiles AS brewfile
            WHERE brewfile.id = target_id AND brewfile.compiled_policy_revision IS NOT NULL AND (
                brewfile.compiled_policy_revision = (SELECT state.current_baseline_revision FROM public.policy_state AS state WHERE state.singleton)
                OR (brewfile.target_group_id IS NOT NULL AND brewfile.compiled_policy_revision = (
                    SELECT max(activation.baseline_revision) FROM public.policy_scoped_activations AS activation
                    WHERE activation.selector_kind = 'group' AND activation.group_id = brewfile.target_group_id))
                OR (brewfile.target_device_id IS NOT NULL AND brewfile.compiled_policy_revision = (
                    SELECT max(activation.baseline_revision) FROM public.policy_scoped_activations AS activation
                    WHERE activation.selector_kind = 'device' AND activation.endpoint_id = brewfile.target_device_id))
            )
        ) THEN
            RAISE EXCEPTION 'Brewfile is compiled into live policy' USING ERRCODE = 'foreign_key_violation';
        END IF;
        DELETE FROM public.fleet_config_resource_keys WHERE resource_class = 'brewfile' AND resource_id = target_id;
        DELETE FROM public.brewfiles WHERE id = target_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'fleet configuration resource not found' USING ERRCODE = 'no_data_found';
        END IF;
    ELSIF target_class = 'group' THEN
        PERFORM 1 FROM public.device_groups WHERE id = target_id FOR UPDATE;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'fleet configuration resource not found' USING ERRCODE = 'no_data_found';
        END IF;
        -- Another feature's per-group setting would cascade silently.
        IF EXISTS (SELECT 1 FROM public.device_group_diagnostics_levels WHERE group_id = target_id) THEN
            RAISE EXCEPTION 'group carries another feature setting' USING ERRCODE = 'foreign_key_violation';
        END IF;
        DELETE FROM public.fleet_config_resource_keys WHERE resource_class = 'group' AND resource_id = target_id;
        DELETE FROM public.device_group_rule_evaluations WHERE group_id = target_id;
        DELETE FROM public.device_group_rules WHERE group_id = target_id;
        DELETE FROM public.device_group_mutation_receipts WHERE group_id = target_id;
        DELETE FROM public.device_group_brewfile_priorities WHERE group_id = target_id;
        DELETE FROM public.device_group_membership_spans WHERE group_id = target_id;
        -- The current-revision key is deferred; revisions go before their group.
        DELETE FROM public.device_group_revisions WHERE group_id = target_id;
        DELETE FROM public.device_groups WHERE id = target_id;
    ELSE
        RAISE EXCEPTION 'invalid fleet configuration resource class' USING ERRCODE = 'invalid_parameter_value';
    END IF;
END;
$$;

CREATE OR REPLACE FUNCTION public.erase_revoked_device(p_device uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    affected uuid[];
    emptied uuid[];
    claims uuid[];
BEGIN
    PERFORM 1 FROM public.managed_endpoints
    WHERE id = p_device AND status = 'revoked'
    FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'device still holds authority' USING ERRCODE = '23514', CONSTRAINT = 'device_erasure_revoked';
    END IF;
    -- Signed pre-authorised recovery and an outstanding repair keep these two
    -- ON DELETE RESTRICT references until maintenance ends recovery (#2514).
    IF EXISTS (SELECT 1 FROM public.preauthorized_enrollment_authorization_uses WHERE endpoint_id = p_device)
        OR EXISTS (SELECT 1 FROM public.preauthorized_enrollment_repair_links WHERE old_endpoint_id = p_device) THEN
        RAISE EXCEPTION 'pre-authorised recovery still names the device' USING ERRCODE = '23514', CONSTRAINT = 'device_erasure_recovery_open';
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.mdm_agent_device_correlations AS correlation
        JOIN public.mdm_enrolments AS enrolment ON enrolment.device_channel_id = correlation.device_channel_id
        WHERE correlation.agent_device_id = p_device AND enrolment.enabled
    ) THEN
        RAISE EXCEPTION 'device is still enrolled in MDM' USING ERRCODE = '23514', CONSTRAINT = 'device_erasure_mdm_enrolled';
    END IF;
    IF EXISTS (SELECT 1 FROM public.brewfiles WHERE target_device_id = p_device)
        OR EXISTS (SELECT 1 FROM public.brewfile_policy_contributions WHERE target_device_id = p_device) THEN
        RAISE EXCEPTION 'a Brewfile still targets the device' USING ERRCODE = '23514', CONSTRAINT = 'device_erasure_brewfile_targeted';
    END IF;
    IF EXISTS (
        SELECT 1 FROM public.operation_targets
        WHERE endpoint_id = p_device AND state IN ('queued', 'offered', 'acknowledged', 'running')
    ) OR EXISTS (
        SELECT 1 FROM public.operation_schedule_targets AS target
        JOIN public.operation_schedules AS schedule ON schedule.id = target.schedule_id
        WHERE target.endpoint_id = p_device AND schedule.state = 'pending'
    ) OR EXISTS (
        SELECT 1 FROM public.operation_campaign_targets AS target
        JOIN public.operation_campaigns AS campaign ON campaign.id = target.campaign_id
        WHERE target.endpoint_id = p_device AND campaign.state NOT IN ('completed', 'cancelled')
    ) THEN
        RAISE EXCEPTION 'unfinished work still names the device' USING ERRCODE = '23514', CONSTRAINT = 'device_erasure_work_pending';
    END IF;
    PERFORM set_config('brewmdm.erasing_device', p_device::text, true);

    -- Links from the retired MDM channel and from the external provider import.
    -- A re-import or a new enrolment starts uncorrelated, with no history.
    DELETE FROM public.mdm_self_service_request_receipts WHERE device_id = p_device;
    DELETE FROM public.mdm_self_service_requests WHERE device_id = p_device;
    DELETE FROM public.mdm_correlation_resolutions WHERE agent_device_id = p_device;
    UPDATE public.mdm_layer_device_state
    SET correlation_agent_device_id = NULL, correlation_status = NULL, updated_at = clock_timestamp()
    WHERE correlation_agent_device_id = p_device;
    UPDATE public.mdm_agent_device_correlations
    SET agent_device_id = NULL, status = 'uncorrelated', confidence = 'none',
        evidence = '{"basis":"current-correlation-evaluation","tuple":"unavailable"}'::jsonb,
        evidence_digest = sha256(convert_to('{"basis":"current-correlation-evaluation","tuple":"unavailable"}', 'UTF8')),
        evaluated_at = clock_timestamp()
    WHERE agent_device_id = p_device;
    DELETE FROM public.external_device_metadata_owner_bindings WHERE endpoint_id = p_device;
    DELETE FROM public.external_device_metadata_correlations WHERE endpoint_id = p_device;

    -- Targeting and authored per-device settings.
    DELETE FROM public.device_group_membership_spans WHERE endpoint_id = p_device;
    -- Companion notices: receipts follow their recipient row.
    DELETE FROM public.device_message_recipients WHERE device_id = p_device;
    DELETE FROM public.endpoint_secret_device_targets WHERE endpoint_id = p_device;
    DELETE FROM public.vetted_command_default_targets WHERE endpoint_id = p_device;
    DELETE FROM public.mirror_assignment_targets WHERE endpoint_id = p_device;
    DELETE FROM public.device_diagnostics_levels WHERE device_id = p_device;
    DELETE FROM public.endpoint_update_assignments WHERE device_id = p_device;
    DELETE FROM public.operation_schedule_maintenance_deferrals WHERE subject_id = p_device;

    -- Package evidence, vulnerabilities and availability.
    DELETE FROM public.homebrew_package_adoption_current WHERE device_id = p_device;
    DELETE FROM public.homebrew_package_adoption_decisions WHERE device_id = p_device;
    DELETE FROM public.homebrew_package_source_decisions WHERE device_id = p_device;
    DELETE FROM public.homebrew_package_incarnations WHERE device_id = p_device;
    DELETE FROM public.homebrew_package_inventory_witnesses WHERE device_id = p_device;
    DELETE FROM public.homebrew_package_operation_evidence WHERE device_id = p_device;
    DELETE FROM public.advisory_findings WHERE device_id = p_device;
    DELETE FROM public.advisory_package_assessments WHERE device_id = p_device;
    DELETE FROM public.advisory_finding_transitions WHERE device_id = p_device;
    DELETE FROM public.remediation_decisions WHERE device_id = p_device;
    DELETE FROM public.remediation_automatic_actions WHERE device_id = p_device;
    DELETE FROM public.catalogue_availability_current_disagreements WHERE device_id = p_device;
    DELETE FROM public.catalogue_availability_disagreement_events WHERE device_id = p_device;
    DELETE FROM public.catalogue_availability_endpoint_rows WHERE device_id = p_device;
    -- A retained SBOM bundle is one signed document: one that holds this
    -- device's inventory goes whole, and can be generated again without it.
    DELETE FROM public.sbom_attestation_artifacts
    WHERE scope_device_id = p_device
       OR id IN (SELECT artifact_id FROM public.sbom_attestation_artifact_inventory_selections WHERE device_id = p_device);
    DELETE FROM public.mirror_artefact_admission_decisions WHERE endpoint_id = p_device;
    DELETE FROM public.mirror_assignment_events WHERE endpoint_id = p_device;
    DELETE FROM public.mirror_assignment_endpoint_state WHERE endpoint_id = p_device;

    -- Homebrew operations. A record that named only this device goes whole; one
    -- that also named others loses this device's target and evidence.
    DELETE FROM public.endpoint_secret_deliveries WHERE endpoint_id = p_device;
    DELETE FROM public.upgrade_safety_deferral_events
    WHERE deferral_id IN (SELECT deferral_id FROM public.upgrade_safety_deferrals WHERE device_id = p_device);
    DELETE FROM public.upgrade_safety_deferrals WHERE device_id = p_device;
    affected := ARRAY(
        SELECT operation_id FROM public.operation_targets WHERE endpoint_id = p_device
        UNION
        SELECT id FROM public.operations WHERE creator_device_id = p_device
    );
    DELETE FROM public.operation_dead_letters WHERE endpoint_id = p_device;
    DELETE FROM public.operation_failure_receipts WHERE endpoint_id = p_device;
    DELETE FROM public.operation_result_receipts WHERE endpoint_id = p_device;
    DELETE FROM public.operation_output_manifests WHERE endpoint_id = p_device;
    DELETE FROM public.operation_output_chunks WHERE endpoint_id = p_device;
    DELETE FROM public.operation_starts WHERE endpoint_id = p_device;
    DELETE FROM public.operation_acknowledgements WHERE endpoint_id = p_device;
    -- A target and its current attempt name each other, so one statement.
    WITH attempts AS (DELETE FROM public.operation_delivery_attempts WHERE endpoint_id = p_device)
    DELETE FROM public.operation_targets WHERE endpoint_id = p_device;
    emptied := ARRAY(
        SELECT candidate.id FROM unnest(affected) AS candidate(id)
        WHERE NOT EXISTS (SELECT 1 FROM public.operation_targets AS target WHERE target.operation_id = candidate.id)
    );
    DELETE FROM public.operation_campaign_children WHERE operation_id = ANY (emptied);
    DELETE FROM public.operation_cancel_receipts WHERE operation_id = ANY (emptied);
    DELETE FROM public.operation_create_receipts WHERE operation_id = ANY (emptied);
    DELETE FROM public.operations WHERE id = ANY (emptied);
    -- The operation read requires the recorded member count to equal its targets.
    UPDATE public.operation_device_group_provenance AS provenance
    SET membership_count = (SELECT count(*) FROM public.operation_targets AS target WHERE target.operation_id = provenance.operation_id)
    WHERE provenance.operation_id = ANY (affected);
    WITH proposals AS (
        DELETE FROM public.catalogue_request_policy_proposals
        WHERE request_id IN (SELECT id FROM public.catalogue_requests WHERE creator_device_id = p_device)
    ), receipts AS (
        DELETE FROM public.catalogue_request_mutation_receipts
        WHERE request_id IN (SELECT id FROM public.catalogue_requests WHERE creator_device_id = p_device)
    )
    DELETE FROM public.catalogue_requests WHERE creator_device_id = p_device;

    -- Tap operations.
    affected := ARRAY(SELECT operation_id FROM public.tap_operation_targets WHERE endpoint_id = p_device);
    DELETE FROM public.tap_operation_failure_receipts WHERE endpoint_id = p_device;
    DELETE FROM public.tap_operation_result_receipts WHERE endpoint_id = p_device;
    DELETE FROM public.tap_operation_starts WHERE endpoint_id = p_device;
    DELETE FROM public.tap_operation_acknowledgements WHERE endpoint_id = p_device;
    WITH attempts AS (DELETE FROM public.tap_operation_delivery_attempts WHERE endpoint_id = p_device)
    DELETE FROM public.tap_operation_targets WHERE endpoint_id = p_device;
    DELETE FROM public.tap_operations AS operation
    WHERE operation.id = ANY (affected)
      AND NOT EXISTS (SELECT 1 FROM public.tap_operation_targets AS target WHERE target.operation_id = operation.id);

    -- Read-only commands and saved checks.
    affected := ARRAY(
        SELECT invocation_id FROM public.command_targets WHERE endpoint_id = p_device
        UNION
        SELECT invocation_id FROM public.command_results WHERE endpoint_id = p_device
    );
    DELETE FROM public.vetted_command_results WHERE endpoint_id = p_device;
    DELETE FROM public.command_results WHERE endpoint_id = p_device;
    DELETE FROM public.command_failure_receipts WHERE endpoint_id = p_device;
    DELETE FROM public.command_output_chunks WHERE endpoint_id = p_device;
    DELETE FROM public.command_delivery_attempts WHERE endpoint_id = p_device;
    DELETE FROM public.command_targets WHERE endpoint_id = p_device;
    emptied := ARRAY(
        SELECT candidate.id FROM unnest(affected) AS candidate(id)
        WHERE NOT EXISTS (SELECT 1 FROM public.command_targets AS target WHERE target.invocation_id = candidate.id)
          AND NOT EXISTS (SELECT 1 FROM public.command_results AS result WHERE result.invocation_id = candidate.id)
    );
    DELETE FROM public.vetted_command_runs WHERE command_invocation_id = ANY (emptied);
    DELETE FROM public.command_invocations WHERE id = ANY (emptied);

    -- Policy delivery and compliance.
    DELETE FROM public.device_homebrew_compliance_state WHERE device_id = p_device;
    DELETE FROM public.homebrew_containment_unexpected_changes WHERE device_id = p_device;
    DELETE FROM public.homebrew_containment_reports WHERE device_id = p_device;
    DELETE FROM public.brewfile_execution_history WHERE endpoint_id = p_device;
    DELETE FROM public.brew_configuration_endpoint_state WHERE endpoint_id = p_device;
    DELETE FROM public.policy_application_acknowledgement_audits WHERE endpoint_id = p_device;
    DELETE FROM public.policy_application_acknowledgements WHERE endpoint_id = p_device;
    DELETE FROM public.policy_delivery_records WHERE endpoint_id = p_device;
    DELETE FROM public.tap_trust_application_reports WHERE device_id = p_device;
    DELETE FROM public.policy_effective_bundles WHERE device_id = p_device;
    DELETE FROM public.policy_device_heads WHERE device_id = p_device;
    DELETE FROM public.policy_bootstrap_entitlements WHERE device_id = p_device;
    DELETE FROM public.version_lock_signed_application_receipts WHERE endpoint_id = p_device;
    DELETE FROM public.version_lock_application_receipts WHERE endpoint_id = p_device;
    DELETE FROM public.version_lock_assignments WHERE endpoint_id = p_device;

    -- Inventory, facts, analytics and logs.
    DELETE FROM public.device_homebrew_inventory_package_changes WHERE device_id = p_device;
    DELETE FROM public.device_homebrew_inventory_current_packages WHERE device_id = p_device;
    DELETE FROM public.device_homebrew_inventory_heads WHERE device_id = p_device;
    DELETE FROM public.device_homebrew_dependency_edge_current WHERE device_id = p_device;
    DELETE FROM public.device_homebrew_dependency_edge_heads WHERE device_id = p_device;
    DELETE FROM public.homebrew_dependency_edge_observations WHERE device_id = p_device;
    DELETE FROM public.install_candidate_licence_evidence_packages WHERE device_id = p_device;
    DELETE FROM public.install_candidate_licence_evidence WHERE device_id = p_device;
    DELETE FROM public.homebrew_inventory_observations WHERE device_id = p_device;
    DELETE FROM public.homebrew_inventory_evidence_payloads WHERE device_id = p_device;
    DELETE FROM public.homebrew_inventory_evidence_descriptors WHERE device_id = p_device;
    DELETE FROM public.device_fact_heads WHERE device_id = p_device;
    DELETE FROM public.device_fact_observations WHERE device_id = p_device;
    DELETE FROM public.custom_attribute_values WHERE device_id = p_device;
    DELETE FROM public.custom_attribute_reports WHERE device_id = p_device;
    DELETE FROM public.command_analytics_counters WHERE device_id = p_device;
    DELETE FROM public.command_analytics_windows WHERE device_id = p_device;
    DELETE FROM public.command_analytics_user_origin_counters WHERE device_id = p_device;
    DELETE FROM public.command_analytics_user_origin_windows WHERE device_id = p_device;
    DELETE FROM public.command_analytics_user_origin_statuses WHERE device_id = p_device;
    DELETE FROM public.endpoint_log_stream_records WHERE device_id = p_device;
    DELETE FROM public.endpoint_log_stream_batches WHERE device_id = p_device;
    DELETE FROM public.endpoint_log_stream_refused_receipts WHERE device_id = p_device;
    DELETE FROM public.endpoint_log_stream_configurations WHERE device_id = p_device;
    DELETE FROM public.endpoint_stopped_reporting WHERE endpoint_id = p_device;
    DELETE FROM public.device_runtime_surface_status WHERE device_id = p_device;

    -- Operator details, notes, custody and directory assignment.
    DELETE FROM public.device_metadata_mutation_receipts WHERE device_id = p_device;
    WITH revisions AS (
        DELETE FROM public.device_operator_note_revisions
        WHERE entry_id IN (SELECT id FROM public.device_operator_note_entries WHERE device_id = p_device)
    )
    DELETE FROM public.device_operator_note_entries WHERE device_id = p_device;
    DELETE FROM public.device_custodian_assignments WHERE device_id = p_device;
    DELETE FROM public.device_details WHERE device_id = p_device;
    DELETE FROM public.device_directory_assignments WHERE device_id = p_device;

    -- Retirement receipt: the device leaves the member list, and a receipt that
    -- named only this device goes whole.
    UPDATE public.endpoint_retirement_receipts AS receipt
    SET receipt = jsonb_set(receipt.receipt, '{members}', COALESCE((
        SELECT jsonb_agg(member.value ORDER BY member.ordinality)
        FROM jsonb_array_elements(receipt.receipt -> 'members') WITH ORDINALITY AS member(value, ordinality)
        WHERE member.value ->> 'deviceId' IS DISTINCT FROM p_device::text
    ), '[]'::jsonb))
    WHERE receipt.id IN (SELECT receipt_id FROM public.endpoint_retirement_receipt_members WHERE endpoint_id = p_device);
    affected := ARRAY(SELECT receipt_id FROM public.endpoint_retirement_receipt_members WHERE endpoint_id = p_device);
    DELETE FROM public.endpoint_retirement_receipt_members WHERE endpoint_id = p_device;
    DELETE FROM public.endpoint_retirement_receipts AS receipt
    WHERE receipt.id = ANY (affected)
      AND NOT EXISTS (SELECT 1 FROM public.endpoint_retirement_receipt_members AS member WHERE member.receipt_id = receipt.id);

    -- Device authority. A claim that a pre-authorised use names stays as the
    -- one-use ledger's provenance (recovery closure keeps claim_id, device_id
    -- and key_id as bare historical ids); it and the prepare outcome lose the
    -- proposed name. Every other claim of this device goes with its approval.
    UPDATE public.device_enrollment_claims
    SET proposed_name = 'erased', proposed_placement = NULL
    WHERE id IN (SELECT claim_id FROM public.preauthorized_enrollment_authorization_uses WHERE device_id = p_device AND claim_id IS NOT NULL);
    UPDATE public.preauthorized_enrollment_prepare_outcomes AS outcome
    SET proposed_name = 'erased', updated_at = GREATEST(outcome.updated_at, clock_timestamp())
    WHERE outcome.authorization_id IN (
        SELECT authorization_id FROM public.preauthorized_enrollment_authorization_uses WHERE device_id = p_device
    );
    claims := ARRAY(
        SELECT claim.id FROM public.device_enrollment_claims AS claim
        WHERE claim.reserved_device_id = p_device
          AND NOT EXISTS (SELECT 1 FROM public.preauthorized_enrollment_authorization_uses AS used WHERE used.claim_id = claim.id)
    );
    DELETE FROM public.device_authority_receipts WHERE device_id = p_device OR claim_id = ANY (claims);
    DELETE FROM public.device_key_rotation_terminal_replays
    WHERE operation_id IN (SELECT id FROM public.device_key_rotation_operations WHERE device_id = p_device);
    DELETE FROM public.device_key_rotation_challenges
    WHERE operation_id IN (SELECT id FROM public.device_key_rotation_operations WHERE device_id = p_device);
    WITH rotations AS (DELETE FROM public.device_key_rotation_operations WHERE device_id = p_device)
    DELETE FROM public.device_sessions WHERE device_id = p_device;
    DELETE FROM public.device_authentication_challenges WHERE device_id = p_device;
    DELETE FROM public.device_keys WHERE device_id = p_device;
    DELETE FROM public.device_enrollment_approvals WHERE claim_id = ANY (claims);
    DELETE FROM public.device_enrollment_claims WHERE id = ANY (claims);

    DELETE FROM public.managed_endpoints WHERE id = p_device;
    PERFORM set_config('brewmdm.erasing_device', '', true);
END;
$$;

ALTER TABLE public.mdm_package_catalogue_revisions
    ADD COLUMN target_short_version text
    CHECK (target_short_version IS NULL OR octet_length(target_short_version) BETWEEN 1 AND 255);

-- #4836: an export artifact is stored in parts. Stored exports expire after seven
-- days and there is no compatibility before v1, so they are dropped.
DELETE FROM materialized_export_jobs;
-- An export artifact is stored in parts, so that neither making nor downloading
-- it holds the whole file. The devices an export names are stored beside it:
-- erasing one of them removes the export's content, and a download checks them.
ALTER TABLE materialized_export_artifacts
    DROP CONSTRAINT materialized_export_artifacts_export_id_format_content_dige_key,
    DROP CONSTRAINT materialized_export_artifacts_pkey,
    ADD COLUMN part integer NOT NULL DEFAULT 0 CHECK (part >= 0),
    ADD PRIMARY KEY (export_id, format, part);

-- The job is stored before its parts, and counts its rows afterwards.
GRANT UPDATE (row_count) ON materialized_export_jobs TO brewmdm_app;

CREATE TABLE materialized_export_devices (
    export_id uuid NOT NULL REFERENCES materialized_export_jobs(id) ON DELETE CASCADE,
    device_id uuid NOT NULL,
    PRIMARY KEY (export_id, device_id)
);

CREATE INDEX materialized_export_devices_device_idx
    ON materialized_export_devices (device_id);

REVOKE ALL ON materialized_export_devices FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON materialized_export_devices TO brewmdm_app;

-- The maintenance pass removes unproven ACME accounts.
GRANT DELETE ON mdm_acme_accounts TO brewmdm_app;
