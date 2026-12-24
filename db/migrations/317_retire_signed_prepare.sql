-- brewmdm-migration: 317
-- from-digest: 8071cbe6dea6e394fd665298795ec1563c12df4e53453a80dcb758a40893dc54
-- to-digest: 3962984c2cd708eee01c63d52857ad328c6d33e95c715ccae4866ae72b2249c9
-- Retired writers may still be running during an upgrade. Hold the locks
-- from the emptiness check through the drop in the migration transaction.
LOCK TABLE public.preauthorized_enrollment_repair_links,
           public.preauthorized_enrollment_prepare_outcomes,
           public.preauthorized_enrollment_response_signing_keys
    IN ACCESS EXCLUSIVE MODE;

DO $$
DECLARE
    occupied text;
BEGIN
    SELECT string_agg(name, ', ' ORDER BY name) INTO occupied
    FROM (VALUES
        ('preauthorized_enrollment_repair_links', EXISTS (SELECT 1 FROM public.preauthorized_enrollment_repair_links)),
        ('preauthorized_enrollment_prepare_outcomes', EXISTS (SELECT 1 FROM public.preauthorized_enrollment_prepare_outcomes)),
        ('preauthorized_enrollment_response_signing_keys', EXISTS (SELECT 1 FROM public.preauthorized_enrollment_response_signing_keys))
    ) AS retired(name, has_rows)
    WHERE has_rows;
    IF occupied IS NOT NULL THEN
        RAISE EXCEPTION USING ERRCODE = '55000', CONSTRAINT = 'retired_signed_prepare_empty',
            MESSAGE = format('Retired enrolment tables still contain data (%s). ', occupied)
                || 'On every node, run a server version that has applied migration 316 and reads repair pins from successor authorisations. '
                || 'Check that the latest ID in public.brewmdm_schema_migrations is 316. '
                || 'Stay on that release, back up the database and review the retained rows with your database administrator before retrying. '
                || 'Do not empty these tables to force an upgrade.';
    END IF;
END;
$$;

-- Build the indexes before dropping the empty tables. Dropping them also
-- locks their foreign key parents, including managed_endpoints.
-- Delivery ID is the primary key. The audit event foreign key cascades
-- independently when a delivered event ages out.
CREATE INDEX outbox_delivery_receipts_audit_event_idx ON outbox_delivery_receipts (audit_event_id);

-- The oldest diagnostic batch and its cascades must be found without
-- scanning the fleet while the instance usage row is locked.
CREATE INDEX endpoint_log_batches_expiry_idx ON endpoint_log_stream_batches (retention_class, received_at, id);
CREATE INDEX endpoint_log_refusals_expiry_idx ON endpoint_log_stream_refused_receipts (retention_class, received_at, id);
CREATE INDEX endpoint_log_records_batch_idx ON endpoint_log_stream_records (batch_id);
CREATE INDEX endpoint_log_losses_batch_idx ON endpoint_log_stream_loss_intervals (batch_id);
CREATE INDEX endpoint_log_audit_batch_idx ON endpoint_log_stream_audit_events (batch_id) WHERE batch_id IS NOT NULL;
CREATE INDEX endpoint_log_audit_expiry_idx ON endpoint_log_stream_audit_events (occurred_at, id);

-- Keep interactive and reusable reader staging unchanged. The retired
-- signed path was the only other way a token could qualify.
CREATE OR REPLACE FUNCTION public.reader_stage_authorized(c public.device_enrollment_claims) RETURNS boolean
LANGUAGE sql VOLATILE SET search_path = pg_catalog AS $$
    SELECT c.status = 'approved' AND c.key_possession_verified_at IS NOT NULL
        AND c.consumed_at IS NULL AND c.expires_at > clock_timestamp()
        AND (c.reader_stage).key_sha256 = sha256(c.public_key)
        AND c.key_fingerprint = (c.reader_stage).key_sha256
        AND (c.reader_stage).instance_id = (SELECT instance_id FROM public.brewmdm_instance_identity)
        AND CASE WHEN (c.reader_stage).approval_receipt_id IS NOT NULL THEN
            (c.reader_stage).authorization_id IS NULL AND (c.reader_stage).authorization_use_id IS NULL
            AND NOT EXISTS (SELECT 1 FROM public.preauthorized_enrollment_authorization_uses u WHERE u.claim_id = c.id)
            AND EXISTS (SELECT 1 FROM public.device_enrollment_approvals a
                WHERE a.claim_id = c.id AND a.decision = 'approved' AND a.approval_source = 'interactive'
                  AND a.receipt_id = (c.reader_stage).approval_receipt_id)
        ELSE EXISTS (SELECT 1 FROM public.preauthorized_enrollment_authorization_uses u
            JOIN public.preauthorized_enrollment_authorizations a ON a.id = u.authorization_id
            JOIN public.device_enrollment_approvals approval ON approval.claim_id = u.claim_id
                AND approval.approval_source = 'preauthorized' AND approval.authorization_use_id = u.id
                AND approval.decision = 'approved'
            WHERE u.claim_id = c.id AND u.id = (c.reader_stage).authorization_use_id
              AND u.authorization_id = (c.reader_stage).authorization_id
              AND u.device_id = c.reserved_device_id AND u.key_id = c.reserved_key_id
              AND u.state = 'consumed' AND u.recovery_closed_at IS NULL AND a.expires_at > clock_timestamp()
              AND a.instance_id = (c.reader_stage).instance_id
              AND a.maximum_uses > 1 AND u.key_fingerprint = c.key_fingerprint) END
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
    -- The use holds the live reference until maintenance closes recovery.
    IF EXISTS (SELECT 1 FROM public.preauthorized_enrollment_authorization_uses WHERE endpoint_id = p_device) THEN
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

    -- Keep the claim named by a spent use as history and redact its name.
    -- Every other claim of this device goes with its approval.
    UPDATE public.device_enrollment_claims
    SET proposed_name = 'erased', proposed_placement = NULL
    WHERE id IN (SELECT claim_id FROM public.preauthorized_enrollment_authorization_uses WHERE device_id = p_device AND claim_id IS NOT NULL);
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

-- Uses and audit events have referenced the authorisation directly since
-- reusable tokens were introduced. Drop only the retired signed stores.
DROP TABLE public.preauthorized_enrollment_repair_links;
DROP TABLE public.preauthorized_enrollment_prepare_outcomes;
DROP TABLE public.preauthorized_enrollment_response_signing_keys;

-- Keep the housekeeping predicate from fragment 1721. Only the three
-- maintenance class names already accepted by the receipt table are added.
-- As in 1721, do not scan historical audit rows under the DDL lock.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_housekeeping_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_housekeeping_check CHECK (
    CASE
        WHEN event_type NOT IN ('diagnostics.levels.changed', 'export.downloaded', 'export.materialized', 'foundation.started',
                'onboarding.dismissed', 'retention.maintenance.completed', 'retention.policy.changed') THEN true
        ELSE (CASE
            WHEN event_type = 'diagnostics.levels.changed' THEN
                actor_user_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['scope', 'mutation']
                AND (data - ARRAY['scope', 'mutation']) = '{}'::jsonb
                AND jsonb_typeof(data->'scope') = 'string'
                AND jsonb_typeof(data->'mutation') = 'string'
                AND data->>'mutation' IN ('set', 'cleared')
                AND ((data->>'scope' = 'fleet' AND subject_id IS NULL)
                    OR (data->>'scope' IN ('device', 'group') AND subject_id IS NOT NULL))
            WHEN event_type IN ('export.downloaded', 'export.materialized') THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND data = '{}'::jsonb
            WHEN event_type = 'foundation.started' THEN
                actor_user_id IS NULL
                AND subject_id IS NULL
                AND actor_device_id IS NULL
                AND data = '{}'::jsonb
            WHEN event_type = 'onboarding.dismissed' THEN
                actor_user_id IS NOT NULL
                AND subject_id = actor_user_id
                AND actor_device_id IS NULL
                AND data = '{}'::jsonb
            WHEN event_type = 'retention.maintenance.completed' THEN
                actor_user_id IS NULL
                AND subject_id IS NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'runId', 'class', 'cutoffAt', 'affectedCount', 'completedAt']
                AND (data - ARRAY['schemaVersion', 'runId', 'class', 'cutoffAt', 'affectedCount',
                    'completedAt']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'runId') = 'string'
                AND (((data->>'runId')::uuid)::text) = (data->>'runId')
                AND jsonb_typeof(data->'class') = 'string'
                AND data->>'class' IN ('raw-inventory-evidence', 'normalized-inventory-history', 'audit-events',
                    'transient-auth-device-state', 'ade-minimum-refusals', 'command-output',
                    'operation-delivery-attempts', 'operations', 'command-analytics',
                    'endpoint-log-diagnostic', 'endpoint-log-audit')
                AND jsonb_typeof(data->'cutoffAt') = 'string'
                AND data->>'cutoffAt' ~ 'Z$'
                AND ((data->>'cutoffAt')::timestamptz) IS NOT NULL
                AND jsonb_typeof(data->'affectedCount') = 'number'
                AND ((data->>'affectedCount')::bigint) >= 0
                AND jsonb_typeof(data->'completedAt') = 'string'
                AND data->>'completedAt' ~ 'Z$'
                AND ((data->>'completedAt')::timestamptz) = occurred_at
                AND ((data->>'cutoffAt')::timestamptz) <= ((data->>'completedAt')::timestamptz)
            WHEN event_type = 'retention.policy.changed' THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ? 'revision'
                AND (data - 'revision') = '{}'::jsonb
                AND jsonb_typeof(data->'revision') = 'number'
                AND ((data->>'revision')::numeric) = trunc((data->>'revision')::numeric)
                AND ((data->>'revision')::numeric) >= 1::numeric
                AND ((data->>'revision')::numeric) <= '18446744073709551615'::numeric
        END) IS TRUE
    END
) NOT VALID;
