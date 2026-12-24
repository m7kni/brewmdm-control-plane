-- brewmdm-migration: 250
-- from-digest: 278d6015d8f7e8ef262f631c152f2d417bec59c85ec03fdc729e7a46209ed7b0
-- to-digest: 17dce55e515f4276e2c6a08c8d3edc72eb47da74c8f49121d61ed8e30b8b2472
-- Device record erasure (#255, after #2514), FileVault rotation after reveal
-- (#340), a retired device returning on its record (#2941), Shared iPad and
-- Bluetooth Settings commands (#295, #2915), Apps and Books installs from
-- assignments (#3338), upstream release checks for catalogue titles (#1580),
-- replacement files for hosted DDM assets (#1718) and custom attribute values
-- from a script (#2939). Plain DDL, shared by the fresh schema and migration 250.

-- #255: erase one revoked device's record and data.
-- Step 1. Evidence that must outlive the device keeps its bare id, so these
-- references no longer require the device row: audit rows, and the frozen
-- target sets and policy selectors that a fleet-wide record attests as a
-- whole. Each column stays a uuid; every other reference to managed_endpoints
-- keeps its foreign key, so a family this function misses refuses the erasure
-- instead of surviving it. endpoint_log_stream_audit_events.device_id is ON
-- DELETE CASCADE today, so it must lose its key or erasure would delete audit.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_actor_device_id_fkey;
ALTER TABLE endpoint_secret_audit_events DROP CONSTRAINT endpoint_secret_audit_events_actor_endpoint_id_fkey;
ALTER TABLE endpoint_secret_audit_events DROP CONSTRAINT endpoint_secret_audit_events_delivery_id_fkey;
ALTER TABLE endpoint_log_stream_audit_events DROP CONSTRAINT endpoint_log_stream_audit_events_device_id_fkey;
ALTER TABLE operation_campaign_targets DROP CONSTRAINT operation_campaign_targets_endpoint_id_fkey;
ALTER TABLE operation_schedule_targets DROP CONSTRAINT operation_schedule_targets_endpoint_id_fkey;
ALTER TABLE policy_scoped_activations DROP CONSTRAINT policy_scoped_activations_endpoint_id_fkey;

-- Step 2. Adoption decisions stay immutable. The one exception is the erasure
-- of their own device, named in a transaction-local setting. The application
-- role holds no DELETE on them, so it reaches that path only through
-- erase_revoked_device.
CREATE OR REPLACE FUNCTION refuse_homebrew_package_adoption_decision_mutation() RETURNS trigger
    LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('brewmdm.erasing_device', true) = OLD.device_id::text THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'package adoption decisions are immutable';
END;
$$;

-- Step 3. The purge.
-- The caller proves a fresh Owner or Admin SSO session, checks the typed name
-- and appends device.erased in the same transaction. This function holds its
-- own conditions, so no caller can erase a device that still holds authority,
-- that pre-authorised recovery still names, that MDM still manages, that
-- authored configuration still targets, or that unfinished work still names.
-- Each refusal is a check violation naming one device_erasure_ constraint.
CREATE FUNCTION erase_revoked_device(p_device uuid) RETURNS void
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
    DELETE FROM public.device_group_memberships WHERE endpoint_id = p_device;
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
REVOKE ALL ON FUNCTION erase_revoked_device(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION erase_revoked_device(uuid) TO brewmdm_app;

-- #255: the erasure is a closed audit fact. The person is the actor, the device
-- the subject, and the serial number (null when none was reported) the only
-- content kept. The wraps only admit the event type; its own check closes the shape.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_event_type_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_event_type_check CHECK (
CASE WHEN event_type IN ('device.erased') THEN true ELSE (
CASE WHEN event_type IN ('custom-attribute.value.changed','vulnerability.risk-accepted') THEN true ELSE (
CASE WHEN event_type IN ('mdm.package-catalogue.item-retired','mdm.package-catalogue.revision-retired') THEN true ELSE (
CASE WHEN event_type IN ('mdm.update-latest.resolution-committed', 'settings.outbound-mail.test-recorded', 'command-analytics.user-origin.control-updated') THEN true ELSE (
CASE WHEN event_type = 'report.schedule.changed' THEN true ELSE (
CASE WHEN event_type IN ('mdm.enrolment-link.created', 'mdm.enrolment-link.used', 'mdm.enrolment-link.revoked') THEN true
     WHEN event_type IN ('device-group.deleted', 'mdm.declaration.archived', 'mdm.profile.archived') THEN (true)
     ELSE (CASE WHEN event_type = 'mdm.package-catalogue.delivery-retried' THEN true ELSE (CASE WHEN event_type = 'mdm.profile.delivery-retry-requested' THEN true ELSE (CASE WHEN event_type = 'mdm.ade.manual-sync-requested' THEN true ELSE (CASE WHEN event_type = 'mdm.command.cancelled' THEN true ELSE (
CASE WHEN event_type = 'oidc.first-owner.granted' THEN true ELSE (
CASE WHEN event_type IN ('user-enrolment.signed-in', 'user-enrolment.refused', 'user-enrolment.profile-issued') THEN true ELSE (CASE WHEN event_type = 'mdm.self-service.failed' THEN true ELSE (CASE WHEN event_type IN ('mdm.ade-profile.change-requested', 'mdm.ade-profile.change-resolved') THEN true ELSE (CASE WHEN event_type IN ('access.role.created', 'access.role.updated', 'access.role.retired') THEN true WHEN event_type = 'custom-attribute.definitions.published' THEN true ELSE (CASE WHEN event_type = 'session.elevation.ended' THEN true WHEN event_type = 'device-group.rule.changed' THEN true ELSE (CASE WHEN event_type = 'device.details.changed' THEN true WHEN event_type IN ('user.preassigned', 'oidc.admission.changed', 'scim.user.provisioned', 'user.contact.changed') THEN true ELSE (CASE WHEN event_type IN ('mdm.self-service.offer-set', 'mdm.self-service.offer-withdrawn', 'mdm.self-service.requested', 'mdm.self-service.approved', 'mdm.self-service.rejected') THEN true WHEN event_type IN ('oidc.emergency.bootstrapped', 'oidc.emergency.signed-in', 'oidc.emergency.elevated', 'oidc.emergency.denied', 'oidc.binding.replaced') THEN true ELSE (CASE WHEN event_type = 'settings.runtime.changed' THEN true WHEN event_type IN ('audit.stream.configured', 'audit.stream.paused', 'audit.stream.resumed', 'audit.stream.removed') THEN true WHEN event_type IN ('mdm.package-catalogue.assignment-set', 'mdm.package-catalogue.assignment-withdrawn', 'device.directory-assignment.set', 'device.directory-assignment.cleared') THEN true WHEN event_type = 'package.taxonomy.override.changed' THEN true WHEN event_type IN ('scim.credential.rotated', 'scim.group-mapping.set', 'scim.user.deactivated', 'scim.user.reactivated', 'scim.user.role-changed') THEN true WHEN event_type IN ('mdm.package-catalogue.item-created', 'mdm.package-catalogue.item-renamed', 'mdm.package-catalogue.revision-admitted', 'mdm.package-catalogue.revision-refused', 'mdm.package-catalogue.revision-approved', 'mdm.package-catalogue.revision-promoted') THEN true ELSE (CASE WHEN event_type = 'mdm.application.delivery-requested' THEN true WHEN event_type IN ('mdm.apple-business.activity-requested', 'mdm.apple-business.activity-resolved') THEN true WHEN event_type = 'posture.macos-update-delay.set' THEN true WHEN event_type = 'invitation.resent' THEN true WHEN event_type IN ('mdm.ade.release-timed-out') THEN true ELSE (CASE WHEN event_type IN ('mdm.local-admin.policy-saved', 'mdm.local-admin.credential-requested', 'mdm.local-admin.credential-resolved', 'mdm.local-admin.password-revealed') THEN true ELSE (
CASE WHEN event_type = 'credential.registered' THEN true ELSE (
CASE WHEN event_type IN ('posture.device.recovered','posture.exception.expired') THEN true ELSE (
CASE WHEN event_type IN ('mdm.filevault.rotation-schedule-set', 'mdm.filevault.rotation-scheduled', 'mdm.filevault.rotation-alarm') THEN true ELSE (
CASE WHEN event_type = 'mdm.service-certificate.revocation-recorded' THEN true ELSE (
CASE WHEN event_type = 'posture.ios-update-delay.set' THEN true ELSE (
CASE WHEN event_type IN ('posture.rule.switched-off', 'posture.rule.switched-on', 'posture.device.non-compliant') THEN true ELSE (
CASE WHEN event_type IN ('mdm.recovery-lock.change-requested', 'mdm.recovery-lock.change-resolved', 'mdm.recovery-lock.password-revealed') THEN true ELSE (
CASE WHEN event_type = 'mdm.update-latest.major-withdrawn' THEN true ELSE (
CASE WHEN event_type IN ('mdm.service-certificate.configuration-saved', 'mdm.service-certificate.delivery-requested') THEN true ELSE (
CASE WHEN event_type IN ('posture.exception.granted', 'posture.exception.revoked') THEN true ELSE (
CASE WHEN event_type IN ('mdm.update-latest.intent-set', 'mdm.update-latest.hold-acknowledged') THEN true ELSE (
CASE WHEN event_type = 'mdm.declaration.renamed' THEN true ELSE (
CASE WHEN event_type IN ('mdm.inactive-retirement.threshold-changed', 'mdm.inactive-retirement.exclusions-changed') THEN true ELSE (
CASE WHEN event_type = 'mdm.configuration.withdrawn' THEN true ELSE (
CASE WHEN event_type = 'mdm.declaration.revision-values-read' THEN true ELSE (
CASE WHEN event_type IN ('mdm.baseline.binding-saved', 'mdm.baseline.binding-read', 'mdm.baseline.export-served', 'mdm.baseline.diff-served') THEN true ELSE (
CASE WHEN event_type = 'sensitive.reveal.burst' THEN true ELSE (
CASE WHEN event_type = 'mdm.destructive-command.requested' THEN true ELSE (
CASE WHEN event_type IN ('mdm.activation-lock.bypass-code-escrowed', 'mdm.activation-lock.bypass-code-missed', 'mdm.activation-lock.bypass-code-revealed', 'mdm.activation-lock.policy-requested', 'mdm.activation-lock.bypass-code-baseline') THEN true ELSE (

CASE
    WHEN (event_type = ANY (ARRAY['invitation.create-refused'::text, 'invitation.acceptance-refused'::text])) THEN true
    ELSE
    CASE
        WHEN (event_type = ANY (ARRAY['mdm.enrolment.rebind-refused'::text, 'mdm.enrolment.channel-released'::text])) THEN true
        ELSE
        CASE
            WHEN (event_type = 'mdm.settings-command.requested'::text) THEN true
            ELSE
            CASE
                WHEN (event_type = 'brewfile.source-revised'::text) THEN true
                ELSE (((NOT ((event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))) AND (((event_type <> ALL (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])) AND (((event_type <> ALL (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])) AND (((event_type <> 'mdm.remote-operation.requested'::text) AND (((event_type = 'user.display-name.changed'::text) AND (((actor_user_id IS NOT NULL) AND (actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (subject_id IS NOT NULL) AND (subject_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (actor_device_id IS NULL) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'mutation'::text) AND ((data - 'mutation'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'mutation'::text)) = 'string'::text) AND ((data ->> 'mutation'::text) = ANY (ARRAY['set'::text, 'cleared'::text]))) IS TRUE)) OR ((NOT (event_type = 'user.display-name.changed'::text)) AND (((event_type = ANY (ARRAY['mdm.profile.layer-composed'::text, 'mdm.layer.targeting-carried'::text, 'mdm.layer.unit-rejected'::text, 'mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) AND (((actor_device_id IS NULL) AND ((event_type = ANY (ARRAY['mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) = (actor_user_id IS NOT NULL)) AND ((event_type = ANY (ARRAY['mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) OR (subject_id IS NOT NULL)) AND (jsonb_typeof(data) = 'object'::text) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND ((event_type <> 'mdm.profile.layer-composed'::text) OR ((data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text, 'evaluationId'::text, 'causes'::text, 'causesTruncated'::text, 'causesDigest'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text, 'evaluationId'::text, 'causes'::text, 'causesTruncated'::text, 'causesDigest'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'generation'::text)) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text])) AND (jsonb_typeof((data -> 'evaluationId'::text)) = 'string'::text) AND ((data ->> 'evaluationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND
                CASE
                    WHEN (jsonb_typeof((data -> 'causes'::text)) = 'array'::text) THEN (jsonb_array_length((data -> 'causes'::text)) <= 64)
                    ELSE false
                END AND (jsonb_typeof((data -> 'causesTruncated'::text)) = 'boolean'::text) AND (jsonb_typeof((data -> 'causesDigest'::text)) = 'string'::text) AND ((data ->> 'causesDigest'::text) ~ '^[0-9a-f]{64}$'::text)))) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.profile.layer-composed'::text, 'mdm.layer.targeting-carried'::text, 'mdm.layer.unit-rejected'::text, 'mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text]))) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-escrowed'::text, 'mdm.filevault.prk-escrow-rejected'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.prk-shredded'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.rotation-completed'::text, 'mdm.filevault.rotation-failed'::text, 'mdm.filevault.escrow-anomaly'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.reveal-burst'::text])) AND (((actor_device_id IS NULL) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.reveal-burst'::text])) AND (subject_id IS NULL)) OR ((event_type <> ALL (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.reveal-burst'::text])) AND (subject_id IS NOT NULL))) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.anomaly-resolved'::text])) AND (actor_user_id IS NOT NULL)) OR (event_type = 'mdm.filevault.prk-shredded'::text) OR ((event_type <> ALL (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.prk-shredded'::text])) AND (actor_user_id IS NULL))) AND (jsonb_typeof(data) = 'object'::text) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND
                CASE event_type
                    WHEN 'mdm.filevault.escrow-key-created'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'epoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'epoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)))
                    WHEN 'mdm.filevault.escrow-key-rotated'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'epoch'::text, 'previousEpoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'epoch'::text, 'previousEpoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)) AND brewmdm_filevault_positive_bigint((data -> 'previousEpoch'::text)))
                    WHEN 'mdm.filevault.prk-escrowed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'source'::text, 'epoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'source'::text, 'epoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)) AND ((data ->> 'source'::text) = ANY (ARRAY['security_info'::text, 'rotate_result'::text])))
                    WHEN 'mdm.filevault.prk-escrow-rejected'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = ANY (ARRAY['malformed_cms'::text, 'algorithm_refused'::text, 'unknown_recipient'::text, 'decrypt_failed'::text, 'device_mismatch'::text, 'cross_device_replay'::text, 'oversize'::text, 'unbound_rotate_result'::text, 'unexpected_secret_key'::text, 'escrow_capacity_exceeded'::text])))
                    WHEN 'mdm.filevault.prk-revealed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'fallbackGeneration'::text, 'reasonCode'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'fallbackGeneration'::text, 'reasonCode'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND (((data -> 'fallbackGeneration'::text) = 'null'::jsonb) OR brewmdm_filevault_positive_bigint((data -> 'fallbackGeneration'::text))) AND ((data ->> 'reasonCode'::text) = ANY (ARRAY['user_locked_out'::text, 'device_recovery'::text, 'security_investigation'::text, 'other'::text])))
                    WHEN 'mdm.filevault.prk-shredded'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'reason'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND ((data ->> 'reason'::text) = ANY (ARRAY['confirmed_newer'::text, 'previous_expired'::text, 'erase_acknowledged'::text, 'retention_expired'::text, 'anomaly_resolved'::text])))
                    WHEN 'mdm.filevault.rotation-requested'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)))
                    WHEN 'mdm.filevault.rotation-completed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'toGeneration'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'toGeneration'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)) AND brewmdm_filevault_positive_bigint((data -> 'toGeneration'::text)))
                    WHEN 'mdm.filevault.rotation-failed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'failure'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'failure'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)) AND ((data ->> 'failure'::text) = ANY (ARRAY['command_failed'::text, 'result_rejected'::text, 'expired'::text, 'enrolment_changed'::text, 'unknown_outcome'::text])))
                    WHEN 'mdm.filevault.escrow-anomaly'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = ANY (ARRAY['cross_device_replay'::text, 'third_prk'::text, 'unexpected_secret_key'::text, 'unbound_rotate_result'::text, 'reveal_burst'::text, 'decrypt_panic'::text])))
                    WHEN 'mdm.filevault.anomaly-resolved'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'anomalyAuditId'::text]) AND ((data - ARRAY['schemaVersion'::text, 'anomalyAuditId'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'anomalyAuditId'::text)) = 'string'::text) AND ((data ->> 'anomalyAuditId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text))
                    WHEN 'mdm.filevault.reveal-burst'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = 'reveal_burst'::text))
                    ELSE false
                END) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-escrowed'::text, 'mdm.filevault.prk-escrow-rejected'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.prk-shredded'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.rotation-completed'::text, 'mdm.filevault.rotation-failed'::text, 'mdm.filevault.escrow-anomaly'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.reveal-burst'::text]))) AND (((event_type = 'mdm.profile.filevault-saved'::text) AND (((actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'generation'::text)) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text]))) IS TRUE)) OR ((NOT (event_type = 'mdm.profile.filevault-saved'::text)) AND (((event_type <> ALL (ARRAY['mdm.enrolment-profile.issued'::text, 'mdm.enrolment.retired'::text])) AND (((event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text, 'mdm.profile.route-reselected'::text, 'mdm.profile.generation-retired'::text, 'mdm.profile.declarative-removal'::text])) AND (((subject_id IS NOT NULL) AND (actor_device_id IS NULL) AND ((event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text])) = (actor_user_id IS NOT NULL)) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'generation'::text)) = 'number'::text) AND ((data ->> 'generation'::text) ~ '^[1-9][0-9]{0,18}$'::text) AND (((data ->> 'generation'::text))::numeric <= ('9223372036854775807'::bigint)::numeric) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text]))) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text, 'mdm.profile.route-reselected'::text, 'mdm.profile.generation-retired'::text, 'mdm.profile.declarative-removal'::text]))) AND (event_type = ANY (ARRAY['foundation.started'::text, 'user.bootstrapped'::text, 'user.authenticated'::text, 'credential.disabled'::text, 'recovery.session.created'::text, 'recovery.address.registered'::text, 'recovery.address.changed'::text, 'recovery.token.issued'::text, 'recovery.token.consumed'::text, 'recovery.token.failed'::text, 'recovery.request.unknown'::text, 'development.authentication.used'::text, 'device.enrollment.approved'::text, 'device.enrollment.rejected'::text, 'device.enrollment.completed'::text, 'device.authentication.anomaly'::text, 'device.key.rotated'::text, 'device.authority.revoked'::text, 'device.retirement.completed'::text, 'device.update-ring.assigned'::text, 'device.stopped-reporting'::text, 'diagnostics.levels.changed'::text, 'homebrew-inventory-observation-accepted'::text, 'homebrew.containment-recorded'::text, 'homebrew.containment-violation'::text, 'policy.activated'::text, 'retention.maintenance.completed'::text, 'retention.policy.changed'::text, 'invitation.created'::text, 'invitation.accepted'::text, 'operation.created'::text, 'operation.cancelled'::text, 'operation.schedule.created'::text, 'operation.schedule.cancelled'::text, 'operation.schedule.materialized'::text, 'operation.schedule.failed'::text, 'operation.schedule.expired'::text, 'operation.target.terminal'::text, 'operation.target.dead-lettered'::text, 'export.materialized'::text, 'homebrew.mirror-assignment.published'::text, 'user.role.changed'::text, 'user.disabled'::text, 'user.reinstated'::text, 'user.removed'::text, 'export.downloaded'::text, 'sensitive.value.read'::text, 'onboarding.dismissed'::text, 'mdm.push.token-dead'::text, 'mdm.enrolment.inactive'::text, 'mdm.push.routing-failure'::text, 'mdm.push-certificate.expiring'::text, 'mdm.push-certificate.rejected'::text, 'mdm.bootstrap-token.missing'::text, 'mdm.profile-removal.requested'::text, 'mdm.declaration.saved'::text, 'mdm.declaration.assigned'::text, 'mdm.declaration.unassigned'::text, 'mdm.declarative.enablement-requested'::text, 'mdm.declarative.sync-requested'::text, 'device.enrollment.preauthorization.minted'::text, 'device.enrollment.preauthorization.listed'::text, 'device.enrollment.preauthorization.revoked'::text, 'device.enrollment.preauthorization.mint-refused'::text, 'device.enrollment.preauthorization.list-refused'::text, 'device.enrollment.preauthorization.revoke-refused'::text]))))) OR (event_type = ANY (ARRAY['mdm.enrolment-profile.issued'::text, 'mdm.enrolment.retired'::text])))))))))))) OR (event_type = 'mdm.remote-operation.requested'::text) OR (event_type = ANY (ARRAY['mdm.ade.onboarding.started'::text, 'mdm.ade.onboarding.candidate-validated'::text, 'mdm.ade.onboarding.completed'::text, 'mdm.ade.onboarding.abandoned'::text, 'mdm.ade.onboarding.refused'::text])))) OR (event_type = ANY (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])))) OR (event_type = ANY (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])))) OR (event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))
            END
        END
    END
END
) END
) END
) END) END
) END
) END
) END
) END
) END
) END) END
) END
) END
) END
) END
) END) END) END
) END
) END) END) END) END) END) END) END) END) END) END
) END
) END) END) END) END) END
) END
) END
) END
) END
) END
) NOT VALID;

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_actor_subject_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_actor_subject_check CHECK (
CASE WHEN event_type IN ('device.erased') THEN true ELSE (
CASE WHEN event_type IN ('custom-attribute.value.changed','vulnerability.risk-accepted') THEN true ELSE (
CASE WHEN event_type IN ('mdm.package-catalogue.item-retired','mdm.package-catalogue.revision-retired') THEN true ELSE (
CASE WHEN event_type IN ('mdm.update-latest.resolution-committed', 'settings.outbound-mail.test-recorded', 'command-analytics.user-origin.control-updated') THEN true ELSE (
CASE WHEN event_type = 'report.schedule.changed' THEN true ELSE (
CASE WHEN event_type IN ('mdm.enrolment-link.created', 'mdm.enrolment-link.used', 'mdm.enrolment-link.revoked') THEN true
     WHEN event_type IN ('device-group.deleted', 'mdm.declaration.archived', 'mdm.profile.archived') THEN (actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL)
     ELSE (CASE WHEN event_type = 'mdm.package-catalogue.delivery-retried' THEN true ELSE (CASE WHEN event_type = 'mdm.profile.delivery-retry-requested' THEN true ELSE (CASE WHEN event_type = 'mdm.ade.manual-sync-requested' THEN true ELSE (CASE WHEN event_type = 'mdm.command.cancelled' THEN true ELSE (
CASE WHEN event_type = 'oidc.first-owner.granted' THEN true ELSE (
CASE WHEN event_type IN ('user-enrolment.signed-in', 'user-enrolment.refused', 'user-enrolment.profile-issued') THEN true ELSE (CASE WHEN event_type = 'mdm.self-service.failed' THEN true ELSE (CASE WHEN event_type IN ('mdm.ade-profile.change-requested', 'mdm.ade-profile.change-resolved') THEN true ELSE (CASE WHEN event_type IN ('access.role.created', 'access.role.updated', 'access.role.retired') THEN true WHEN event_type = 'custom-attribute.definitions.published' THEN true ELSE (CASE WHEN event_type = 'session.elevation.ended' THEN true WHEN event_type = 'device-group.rule.changed' THEN true ELSE (CASE WHEN event_type = 'device.details.changed' THEN true WHEN event_type IN ('user.preassigned', 'oidc.admission.changed', 'scim.user.provisioned', 'user.contact.changed') THEN true ELSE (CASE WHEN event_type IN ('mdm.self-service.offer-set', 'mdm.self-service.offer-withdrawn', 'mdm.self-service.requested', 'mdm.self-service.approved', 'mdm.self-service.rejected') THEN true WHEN event_type IN ('oidc.emergency.bootstrapped', 'oidc.emergency.signed-in', 'oidc.emergency.elevated', 'oidc.emergency.denied', 'oidc.binding.replaced') THEN true ELSE (CASE WHEN event_type = 'settings.runtime.changed' THEN true WHEN event_type IN ('audit.stream.configured', 'audit.stream.paused', 'audit.stream.resumed', 'audit.stream.removed') THEN true WHEN event_type IN ('mdm.package-catalogue.assignment-set', 'mdm.package-catalogue.assignment-withdrawn', 'device.directory-assignment.set', 'device.directory-assignment.cleared') THEN true WHEN event_type = 'package.taxonomy.override.changed' THEN true WHEN event_type IN ('scim.credential.rotated', 'scim.group-mapping.set', 'scim.user.deactivated', 'scim.user.reactivated', 'scim.user.role-changed') THEN true WHEN event_type IN ('mdm.package-catalogue.item-created', 'mdm.package-catalogue.item-renamed', 'mdm.package-catalogue.revision-admitted', 'mdm.package-catalogue.revision-refused', 'mdm.package-catalogue.revision-approved', 'mdm.package-catalogue.revision-promoted') THEN true ELSE (CASE WHEN event_type = 'mdm.application.delivery-requested' THEN true WHEN event_type IN ('mdm.apple-business.activity-requested', 'mdm.apple-business.activity-resolved') THEN true WHEN event_type = 'posture.macos-update-delay.set' THEN true WHEN event_type = 'invitation.resent' THEN true WHEN event_type IN ('mdm.ade.release-timed-out') THEN true ELSE (CASE WHEN event_type IN ('mdm.local-admin.policy-saved', 'mdm.local-admin.credential-requested', 'mdm.local-admin.credential-resolved', 'mdm.local-admin.password-revealed') THEN true ELSE (
CASE WHEN event_type = 'credential.registered' THEN true ELSE (
CASE WHEN event_type IN ('posture.device.recovered','posture.exception.expired') THEN true ELSE (
CASE WHEN event_type IN ('mdm.filevault.rotation-schedule-set', 'mdm.filevault.rotation-scheduled', 'mdm.filevault.rotation-alarm') THEN true ELSE (
CASE WHEN event_type = 'mdm.service-certificate.revocation-recorded' THEN true ELSE (
CASE WHEN event_type = 'posture.ios-update-delay.set' THEN true ELSE (
CASE WHEN event_type IN ('posture.rule.switched-off', 'posture.rule.switched-on', 'posture.device.non-compliant') THEN true ELSE (
CASE WHEN event_type IN ('mdm.recovery-lock.change-requested', 'mdm.recovery-lock.change-resolved', 'mdm.recovery-lock.password-revealed') THEN true ELSE (
CASE WHEN event_type = 'mdm.update-latest.major-withdrawn' THEN true ELSE (
CASE WHEN event_type IN ('mdm.service-certificate.configuration-saved', 'mdm.service-certificate.delivery-requested') THEN true ELSE (
CASE WHEN event_type IN ('posture.exception.granted', 'posture.exception.revoked') THEN true ELSE (
CASE WHEN event_type IN ('mdm.update-latest.intent-set', 'mdm.update-latest.hold-acknowledged') THEN true ELSE (
CASE WHEN event_type = 'mdm.declaration.renamed' THEN true ELSE (
CASE WHEN event_type IN ('mdm.inactive-retirement.threshold-changed', 'mdm.inactive-retirement.exclusions-changed') THEN true ELSE (
CASE WHEN event_type = 'mdm.configuration.withdrawn' THEN true ELSE (
CASE WHEN event_type = 'mdm.declaration.revision-values-read' THEN true ELSE (
CASE WHEN event_type IN ('mdm.baseline.binding-saved', 'mdm.baseline.binding-read', 'mdm.baseline.export-served', 'mdm.baseline.diff-served') THEN true ELSE (
CASE WHEN event_type = 'sensitive.reveal.burst' THEN true ELSE (
CASE WHEN event_type = 'sensitive.value.read' THEN true ELSE (
CASE WHEN event_type = 'mdm.destructive-command.requested' THEN true ELSE (
CASE WHEN event_type IN ('mdm.activation-lock.bypass-code-escrowed', 'mdm.activation-lock.bypass-code-missed', 'mdm.activation-lock.bypass-code-revealed', 'mdm.activation-lock.policy-requested', 'mdm.activation-lock.bypass-code-baseline') THEN true ELSE (

CASE
    WHEN (event_type = ANY (ARRAY['invitation.create-refused'::text, 'invitation.acceptance-refused'::text])) THEN true
    ELSE
    CASE
        WHEN (event_type = ANY (ARRAY['mdm.enrolment.rebind-refused'::text, 'mdm.enrolment.channel-released'::text])) THEN true
        ELSE
        CASE
            WHEN (event_type = 'mdm.settings-command.requested'::text) THEN true
            ELSE
            CASE
                WHEN (event_type = 'brewfile.source-revised'::text) THEN true
                ELSE (((NOT ((event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))) AND (((event_type <> ALL (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])) AND (((event_type <> ALL (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])) AND
                CASE
                    WHEN (event_type = ANY (ARRAY['mdm.ade.onboarding.started'::text, 'mdm.ade.onboarding.candidate-validated'::text, 'mdm.ade.onboarding.completed'::text, 'mdm.ade.onboarding.abandoned'::text, 'mdm.ade.onboarding.refused'::text])) THEN ((actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL) AND ((subject_id)::text = (data ->> 'recordId'::text)))
                    ELSE (((event_type <> 'mdm.remote-operation.requested'::text) AND (((event_type = 'user.display-name.changed'::text) AND (((actor_user_id IS NOT NULL) AND (actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (subject_id IS NOT NULL) AND (subject_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (actor_device_id IS NULL) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'mutation'::text) AND ((data - 'mutation'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'mutation'::text)) = 'string'::text) AND ((data ->> 'mutation'::text) = ANY (ARRAY['set'::text, 'cleared'::text]))) IS TRUE)) OR ((NOT (event_type = 'user.display-name.changed'::text)) AND (((event_type = ANY (ARRAY['mdm.profile.layer-composed'::text, 'mdm.layer.targeting-carried'::text, 'mdm.layer.unit-rejected'::text, 'mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) AND (((actor_device_id IS NULL) AND ((event_type = ANY (ARRAY['mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) = (actor_user_id IS NOT NULL)) AND ((event_type = ANY (ARRAY['mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) OR (subject_id IS NOT NULL)) AND (jsonb_typeof(data) = 'object'::text) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND ((event_type <> 'mdm.profile.layer-composed'::text) OR ((data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text, 'evaluationId'::text, 'causes'::text, 'causesTruncated'::text, 'causesDigest'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text, 'evaluationId'::text, 'causes'::text, 'causesTruncated'::text, 'causesDigest'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'generation'::text)) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text])) AND (jsonb_typeof((data -> 'evaluationId'::text)) = 'string'::text) AND ((data ->> 'evaluationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND
                    CASE
                        WHEN (jsonb_typeof((data -> 'causes'::text)) = 'array'::text) THEN (jsonb_array_length((data -> 'causes'::text)) <= 64)
                        ELSE false
                    END AND (jsonb_typeof((data -> 'causesTruncated'::text)) = 'boolean'::text) AND (jsonb_typeof((data -> 'causesDigest'::text)) = 'string'::text) AND ((data ->> 'causesDigest'::text) ~ '^[0-9a-f]{64}$'::text)))) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.profile.layer-composed'::text, 'mdm.layer.targeting-carried'::text, 'mdm.layer.unit-rejected'::text, 'mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text]))) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-escrowed'::text, 'mdm.filevault.prk-escrow-rejected'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.prk-shredded'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.rotation-completed'::text, 'mdm.filevault.rotation-failed'::text, 'mdm.filevault.escrow-anomaly'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.reveal-burst'::text])) AND (((actor_device_id IS NULL) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.reveal-burst'::text])) AND (subject_id IS NULL)) OR ((event_type <> ALL (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.reveal-burst'::text])) AND (subject_id IS NOT NULL))) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.anomaly-resolved'::text])) AND (actor_user_id IS NOT NULL)) OR (event_type = 'mdm.filevault.prk-shredded'::text) OR ((event_type <> ALL (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.prk-shredded'::text])) AND (actor_user_id IS NULL))) AND (jsonb_typeof(data) = 'object'::text) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND
                    CASE event_type
                        WHEN 'mdm.filevault.escrow-key-created'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'epoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'epoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)))
                        WHEN 'mdm.filevault.escrow-key-rotated'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'epoch'::text, 'previousEpoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'epoch'::text, 'previousEpoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)) AND brewmdm_filevault_positive_bigint((data -> 'previousEpoch'::text)))
                        WHEN 'mdm.filevault.prk-escrowed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'source'::text, 'epoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'source'::text, 'epoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)) AND ((data ->> 'source'::text) = ANY (ARRAY['security_info'::text, 'rotate_result'::text])))
                        WHEN 'mdm.filevault.prk-escrow-rejected'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = ANY (ARRAY['malformed_cms'::text, 'algorithm_refused'::text, 'unknown_recipient'::text, 'decrypt_failed'::text, 'device_mismatch'::text, 'cross_device_replay'::text, 'oversize'::text, 'unbound_rotate_result'::text, 'unexpected_secret_key'::text, 'escrow_capacity_exceeded'::text])))
                        WHEN 'mdm.filevault.prk-revealed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'fallbackGeneration'::text, 'reasonCode'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'fallbackGeneration'::text, 'reasonCode'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND (((data -> 'fallbackGeneration'::text) = 'null'::jsonb) OR brewmdm_filevault_positive_bigint((data -> 'fallbackGeneration'::text))) AND ((data ->> 'reasonCode'::text) = ANY (ARRAY['user_locked_out'::text, 'device_recovery'::text, 'security_investigation'::text, 'other'::text])))
                        WHEN 'mdm.filevault.prk-shredded'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'reason'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND ((data ->> 'reason'::text) = ANY (ARRAY['confirmed_newer'::text, 'previous_expired'::text, 'erase_acknowledged'::text, 'retention_expired'::text, 'anomaly_resolved'::text])))
                        WHEN 'mdm.filevault.rotation-requested'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)))
                        WHEN 'mdm.filevault.rotation-completed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'toGeneration'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'toGeneration'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)) AND brewmdm_filevault_positive_bigint((data -> 'toGeneration'::text)))
                        WHEN 'mdm.filevault.rotation-failed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'failure'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'failure'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)) AND ((data ->> 'failure'::text) = ANY (ARRAY['command_failed'::text, 'result_rejected'::text, 'expired'::text, 'enrolment_changed'::text, 'unknown_outcome'::text])))
                        WHEN 'mdm.filevault.escrow-anomaly'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = ANY (ARRAY['cross_device_replay'::text, 'third_prk'::text, 'unexpected_secret_key'::text, 'unbound_rotate_result'::text, 'reveal_burst'::text, 'decrypt_panic'::text])))
                        WHEN 'mdm.filevault.anomaly-resolved'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'anomalyAuditId'::text]) AND ((data - ARRAY['schemaVersion'::text, 'anomalyAuditId'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'anomalyAuditId'::text)) = 'string'::text) AND ((data ->> 'anomalyAuditId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text))
                        WHEN 'mdm.filevault.reveal-burst'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = 'reveal_burst'::text))
                        ELSE false
                    END) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-escrowed'::text, 'mdm.filevault.prk-escrow-rejected'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.prk-shredded'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.rotation-completed'::text, 'mdm.filevault.rotation-failed'::text, 'mdm.filevault.escrow-anomaly'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.reveal-burst'::text]))) AND (((event_type = 'mdm.profile.filevault-saved'::text) AND (((actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'generation'::text)) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text]))) IS TRUE)) OR ((NOT (event_type = 'mdm.profile.filevault-saved'::text)) AND (((event_type <> ALL (ARRAY['mdm.enrolment-profile.issued'::text, 'mdm.enrolment.retired'::text])) AND (((event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text, 'mdm.profile.route-reselected'::text, 'mdm.profile.generation-retired'::text, 'mdm.profile.declarative-removal'::text])) AND (((subject_id IS NOT NULL) AND (actor_device_id IS NULL) AND ((event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text])) = (actor_user_id IS NOT NULL)) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'generation'::text)) = 'number'::text) AND ((data ->> 'generation'::text) ~ '^[1-9][0-9]{0,18}$'::text) AND (((data ->> 'generation'::text))::numeric <= ('9223372036854775807'::bigint)::numeric) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text]))) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text, 'mdm.profile.route-reselected'::text, 'mdm.profile.generation-retired'::text, 'mdm.profile.declarative-removal'::text]))) AND (((event_type = 'foundation.started'::text) AND (actor_user_id IS NULL) AND (subject_id IS NULL)) OR ((event_type = 'user.bootstrapped'::text) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'user.authenticated'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL) AND (actor_user_id = subject_id)) OR ((event_type = 'credential.disabled'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'recovery.session.created'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['recovery.address.registered'::text, 'recovery.address.changed'::text])) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL) AND (actor_user_id = subject_id)) OR ((event_type = ANY (ARRAY['recovery.token.issued'::text, 'recovery.token.consumed'::text, 'recovery.token.failed'::text])) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'recovery.request.unknown'::text) AND (actor_user_id IS NULL) AND (subject_id IS NULL)) OR ((event_type = 'development.authentication.used'::text) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['device.enrollment.approved'::text, 'device.enrollment.rejected'::text])) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['device.enrollment.completed'::text, 'device.authentication.anomaly'::text, 'device.key.rotated'::text, 'device.stopped-reporting'::text])) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'device.authority.revoked'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'device.retirement.completed'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NULL)) OR ((event_type = 'device.update-ring.assigned'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'diagnostics.levels.changed'::text) AND (actor_user_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['homebrew-inventory-observation-accepted'::text, 'homebrew.containment-violation'::text, 'homebrew.containment-recorded'::text])) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'policy.activated'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'retention.maintenance.completed'::text) AND (actor_user_id IS NULL) AND (subject_id IS NULL)) OR ((event_type = 'retention.policy.changed'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NULL)) OR ((event_type = 'invitation.created'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'invitation.accepted'::text) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'operation.created'::text) AND (subject_id IS NOT NULL) AND (((actor_user_id IS NOT NULL) AND (actor_device_id IS NULL)) OR ((actor_user_id IS NULL) AND (actor_device_id IS NOT NULL)))) OR ((event_type = 'operation.cancelled'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['operation.schedule.created'::text, 'operation.schedule.cancelled'::text])) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['operation.schedule.materialized'::text, 'operation.schedule.failed'::text, 'operation.schedule.expired'::text, 'operation.target.terminal'::text, 'operation.target.dead-lettered'::text])) AND (actor_user_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'export.materialized'::text) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'homebrew.mirror-assignment.published'::text) AND (actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['user.role.changed'::text, 'user.disabled'::text, 'user.reinstated'::text, 'user.removed'::text, 'export.downloaded'::text, 'sensitive.value.read'::text])) AND (actor_user_id IS NOT NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'onboarding.dismissed'::text) AND (actor_user_id IS NOT NULL) AND (subject_id = actor_user_id)) OR ((event_type = ANY (ARRAY['mdm.push.token-dead'::text, 'mdm.enrolment.inactive'::text, 'mdm.push.routing-failure'::text])) AND (actor_user_id IS NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['mdm.push-certificate.expiring'::text, 'mdm.push-certificate.rejected'::text])) AND (actor_user_id IS NULL) AND (actor_device_id IS NULL) AND (subject_id IS NULL)) OR ((event_type = 'mdm.profile-removal.requested'::text) AND (actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = 'mdm.bootstrap-token.missing'::text) AND (actor_user_id IS NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['mdm.declaration.saved'::text, 'mdm.declaration.assigned'::text, 'mdm.declaration.unassigned'::text, 'mdm.declarative.enablement-requested'::text, 'mdm.declarative.sync-requested'::text])) AND (actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['device.enrollment.preauthorization.minted'::text, 'device.enrollment.preauthorization.revoked'::text, 'device.enrollment.preauthorization.revoke-refused'::text])) AND (actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL)) OR ((event_type = ANY (ARRAY['device.enrollment.preauthorization.listed'::text, 'device.enrollment.preauthorization.mint-refused'::text, 'device.enrollment.preauthorization.list-refused'::text])) AND (actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NULL)))))) OR (event_type = ANY (ARRAY['mdm.enrolment-profile.issued'::text, 'mdm.enrolment.retired'::text])))))))))))) OR (event_type = 'mdm.remote-operation.requested'::text))
                END) OR (event_type = ANY (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])))) OR (event_type = ANY (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])))) OR (event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))
            END
        END
    END
END
) END
) END
) END
) END) END
) END
) END
) END
) END
) END
) END) END
) END
) END
) END
) END
) END) END) END
) END
) END) END) END) END) END) END) END) END) END) END
) END
) END) END) END) END) END
) END
) END
) END
) END
) END
) NOT VALID;

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_check CHECK (
CASE WHEN event_type IN ('device.erased') THEN true ELSE (
CASE WHEN event_type IN ('custom-attribute.value.changed','vulnerability.risk-accepted') THEN true ELSE (
CASE WHEN event_type IN ('mdm.package-catalogue.item-retired','mdm.package-catalogue.revision-retired') THEN true ELSE (
CASE WHEN event_type IN ('mdm.update-latest.resolution-committed', 'settings.outbound-mail.test-recorded', 'command-analytics.user-origin.control-updated') THEN true ELSE (
CASE WHEN event_type = 'report.schedule.changed' THEN true ELSE (
CASE WHEN event_type IN ('mdm.enrolment-link.created', 'mdm.enrolment-link.used', 'mdm.enrolment-link.revoked') THEN true
     WHEN event_type IN ('device-group.deleted', 'mdm.declaration.archived', 'mdm.profile.archived') THEN (data = '{}'::jsonb)
     ELSE (CASE WHEN event_type = 'mdm.package-catalogue.delivery-retried' THEN true ELSE (CASE WHEN event_type = 'mdm.profile.delivery-retry-requested' THEN true ELSE (CASE WHEN event_type = 'mdm.ade.manual-sync-requested' THEN true ELSE (CASE WHEN event_type = 'mdm.command.cancelled' THEN true ELSE (
CASE WHEN event_type = 'oidc.first-owner.granted' THEN true ELSE (
CASE WHEN event_type IN ('user-enrolment.signed-in', 'user-enrolment.refused', 'user-enrolment.profile-issued') THEN true ELSE (CASE WHEN event_type = 'mdm.self-service.failed' THEN true ELSE (CASE WHEN event_type IN ('mdm.ade-profile.change-requested', 'mdm.ade-profile.change-resolved') THEN true ELSE (CASE WHEN event_type IN ('access.role.created', 'access.role.updated', 'access.role.retired') THEN true WHEN event_type = 'custom-attribute.definitions.published' THEN true ELSE (CASE WHEN event_type = 'session.elevation.ended' THEN true WHEN event_type = 'device-group.rule.changed' THEN true ELSE (CASE WHEN event_type = 'device.details.changed' THEN true WHEN event_type IN ('user.preassigned', 'oidc.admission.changed', 'scim.user.provisioned', 'user.contact.changed') THEN true ELSE (CASE WHEN event_type IN ('mdm.self-service.offer-set', 'mdm.self-service.offer-withdrawn', 'mdm.self-service.requested', 'mdm.self-service.approved', 'mdm.self-service.rejected') THEN true WHEN event_type IN ('oidc.emergency.bootstrapped', 'oidc.emergency.signed-in', 'oidc.emergency.elevated', 'oidc.emergency.denied', 'oidc.binding.replaced') THEN true ELSE (CASE WHEN event_type = 'settings.runtime.changed' THEN true WHEN event_type IN ('audit.stream.configured', 'audit.stream.paused', 'audit.stream.resumed', 'audit.stream.removed') THEN true WHEN event_type IN ('mdm.package-catalogue.assignment-set', 'mdm.package-catalogue.assignment-withdrawn', 'device.directory-assignment.set', 'device.directory-assignment.cleared') THEN true WHEN event_type = 'package.taxonomy.override.changed' THEN true WHEN event_type IN ('scim.credential.rotated', 'scim.group-mapping.set', 'scim.user.deactivated', 'scim.user.reactivated', 'scim.user.role-changed') THEN true WHEN event_type IN ('mdm.package-catalogue.item-created', 'mdm.package-catalogue.item-renamed', 'mdm.package-catalogue.revision-admitted', 'mdm.package-catalogue.revision-refused', 'mdm.package-catalogue.revision-approved', 'mdm.package-catalogue.revision-promoted') THEN true ELSE (CASE WHEN event_type = 'mdm.application.delivery-requested' THEN true WHEN event_type IN ('mdm.apple-business.activity-requested', 'mdm.apple-business.activity-resolved') THEN true WHEN event_type = 'posture.macos-update-delay.set' THEN true WHEN event_type = 'invitation.resent' THEN true WHEN event_type IN ('mdm.ade.release-timed-out') THEN true ELSE (CASE WHEN event_type IN ('mdm.local-admin.policy-saved', 'mdm.local-admin.credential-requested', 'mdm.local-admin.credential-resolved', 'mdm.local-admin.password-revealed') THEN true ELSE (
CASE WHEN event_type = 'credential.registered' THEN true ELSE (
CASE WHEN event_type IN ('posture.device.recovered','posture.exception.expired') THEN true ELSE (
CASE WHEN event_type IN ('mdm.filevault.rotation-schedule-set', 'mdm.filevault.rotation-scheduled', 'mdm.filevault.rotation-alarm') THEN true ELSE (
CASE WHEN event_type = 'mdm.service-certificate.revocation-recorded' THEN true ELSE (
CASE WHEN event_type = 'posture.ios-update-delay.set' THEN true ELSE (
CASE WHEN event_type IN ('posture.rule.switched-off', 'posture.rule.switched-on', 'posture.device.non-compliant') THEN true ELSE (
CASE WHEN event_type IN ('mdm.recovery-lock.change-requested', 'mdm.recovery-lock.change-resolved', 'mdm.recovery-lock.password-revealed') THEN true ELSE (
CASE WHEN event_type = 'mdm.update-latest.major-withdrawn' THEN true ELSE (
CASE WHEN event_type IN ('mdm.service-certificate.configuration-saved', 'mdm.service-certificate.delivery-requested') THEN true ELSE (
CASE WHEN event_type IN ('posture.exception.granted', 'posture.exception.revoked') THEN true ELSE (
CASE WHEN event_type IN ('mdm.update-latest.intent-set', 'mdm.update-latest.hold-acknowledged') THEN true ELSE (
CASE WHEN event_type = 'mdm.declaration.renamed' THEN true ELSE (
CASE WHEN event_type IN ('mdm.inactive-retirement.threshold-changed', 'mdm.inactive-retirement.exclusions-changed') THEN true ELSE (
CASE WHEN event_type = 'mdm.configuration.withdrawn' THEN true ELSE (
CASE WHEN event_type = 'mdm.declaration.revision-values-read' THEN true ELSE (
CASE WHEN event_type IN ('mdm.baseline.binding-saved', 'mdm.baseline.binding-read', 'mdm.baseline.export-served', 'mdm.baseline.diff-served') THEN true ELSE (
CASE WHEN event_type = 'sensitive.reveal.burst' THEN true ELSE (
CASE WHEN event_type = 'sensitive.value.read' THEN true ELSE (
CASE WHEN event_type = 'mdm.destructive-command.requested' THEN true ELSE (
CASE WHEN event_type IN ('mdm.activation-lock.bypass-code-escrowed', 'mdm.activation-lock.bypass-code-missed', 'mdm.activation-lock.bypass-code-revealed', 'mdm.activation-lock.policy-requested', 'mdm.activation-lock.bypass-code-baseline') THEN true ELSE (

CASE
    WHEN (event_type = ANY (ARRAY['invitation.create-refused'::text, 'invitation.acceptance-refused'::text])) THEN true
    ELSE
    CASE
        WHEN (event_type = ANY (ARRAY['mdm.enrolment.rebind-refused'::text, 'mdm.enrolment.channel-released'::text])) THEN true
        ELSE
        CASE
            WHEN (event_type = 'mdm.settings-command.requested'::text) THEN true
            ELSE
            CASE
                WHEN (event_type = 'brewfile.source-revised'::text) THEN true
                ELSE (((NOT ((event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))) AND (((event_type <> ALL (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])) AND (((event_type <> ALL (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])) AND
                CASE
                    WHEN (event_type = ANY (ARRAY['mdm.ade.onboarding.started'::text, 'mdm.ade.onboarding.candidate-validated'::text, 'mdm.ade.onboarding.completed'::text, 'mdm.ade.onboarding.abandoned'::text, 'mdm.ade.onboarding.refused'::text])) THEN ((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['sessionId'::text, 'recordId'::text, 'reason'::text]) AND ((data - ARRAY['sessionId'::text, 'recordId'::text, 'reason'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'sessionId'::text)) = 'string'::text) AND (jsonb_typeof((data -> 'recordId'::text)) = 'string'::text) AND ((data ->> 'sessionId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'::text) AND ((data ->> 'recordId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'::text) AND ((data ->> 'reason'::text) = ANY (ARRAY['accepted'::text, 'invalid-request'::text, 'upload-invalid'::text, 'stale'::text, 'pending'::text, 'server-change'::text, 'acknowledgment-required'::text, 'custody-unavailable'::text, 'provider-unavailable'::text, 'rate-limited'::text])))
                    ELSE (((event_type <> 'mdm.remote-operation.requested'::text) AND (((event_type = 'user.display-name.changed'::text) AND (((actor_user_id IS NOT NULL) AND (actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (subject_id IS NOT NULL) AND (subject_id <> '00000000-0000-0000-0000-000000000000'::uuid) AND (actor_device_id IS NULL) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'mutation'::text) AND ((data - 'mutation'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'mutation'::text)) = 'string'::text) AND ((data ->> 'mutation'::text) = ANY (ARRAY['set'::text, 'cleared'::text]))) IS TRUE)) OR ((NOT (event_type = 'user.display-name.changed'::text)) AND (((event_type = ANY (ARRAY['mdm.profile.layer-composed'::text, 'mdm.layer.targeting-carried'::text, 'mdm.layer.unit-rejected'::text, 'mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) AND (((actor_device_id IS NULL) AND ((event_type = ANY (ARRAY['mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) = (actor_user_id IS NOT NULL)) AND ((event_type = ANY (ARRAY['mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text])) OR (subject_id IS NOT NULL)) AND (jsonb_typeof(data) = 'object'::text) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND ((event_type <> 'mdm.profile.layer-composed'::text) OR ((data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text, 'evaluationId'::text, 'causes'::text, 'causesTruncated'::text, 'causesDigest'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text, 'evaluationId'::text, 'causes'::text, 'causesTruncated'::text, 'causesDigest'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'generation'::text)) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text])) AND (jsonb_typeof((data -> 'evaluationId'::text)) = 'string'::text) AND ((data ->> 'evaluationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND
                    CASE
                        WHEN (jsonb_typeof((data -> 'causes'::text)) = 'array'::text) THEN (jsonb_array_length((data -> 'causes'::text)) <= 64)
                        ELSE false
                    END AND (jsonb_typeof((data -> 'causesTruncated'::text)) = 'boolean'::text) AND (jsonb_typeof((data -> 'causesDigest'::text)) = 'string'::text) AND ((data ->> 'causesDigest'::text) ~ '^[0-9a-f]{64}$'::text)))) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.profile.layer-composed'::text, 'mdm.layer.targeting-carried'::text, 'mdm.layer.unit-rejected'::text, 'mdm.correlation.resolved'::text, 'mdm.layer.composer-paused'::text, 'mdm.layer.composer-resumed'::text]))) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-escrowed'::text, 'mdm.filevault.prk-escrow-rejected'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.prk-shredded'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.rotation-completed'::text, 'mdm.filevault.rotation-failed'::text, 'mdm.filevault.escrow-anomaly'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.reveal-burst'::text])) AND (((actor_device_id IS NULL) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.reveal-burst'::text])) AND (subject_id IS NULL)) OR ((event_type <> ALL (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.reveal-burst'::text])) AND (subject_id IS NOT NULL))) AND (((event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.anomaly-resolved'::text])) AND (actor_user_id IS NOT NULL)) OR (event_type = 'mdm.filevault.prk-shredded'::text) OR ((event_type <> ALL (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.prk-shredded'::text])) AND (actor_user_id IS NULL))) AND (jsonb_typeof(data) = 'object'::text) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND
                    CASE event_type
                        WHEN 'mdm.filevault.escrow-key-created'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'epoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'epoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)))
                        WHEN 'mdm.filevault.escrow-key-rotated'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'epoch'::text, 'previousEpoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'epoch'::text, 'previousEpoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)) AND brewmdm_filevault_positive_bigint((data -> 'previousEpoch'::text)))
                        WHEN 'mdm.filevault.prk-escrowed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'source'::text, 'epoch'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'source'::text, 'epoch'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND brewmdm_filevault_positive_bigint((data -> 'epoch'::text)) AND ((data ->> 'source'::text) = ANY (ARRAY['security_info'::text, 'rotate_result'::text])))
                        WHEN 'mdm.filevault.prk-escrow-rejected'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = ANY (ARRAY['malformed_cms'::text, 'algorithm_refused'::text, 'unknown_recipient'::text, 'decrypt_failed'::text, 'device_mismatch'::text, 'cross_device_replay'::text, 'oversize'::text, 'unbound_rotate_result'::text, 'unexpected_secret_key'::text, 'escrow_capacity_exceeded'::text])))
                        WHEN 'mdm.filevault.prk-revealed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'fallbackGeneration'::text, 'reasonCode'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'fallbackGeneration'::text, 'reasonCode'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND (((data -> 'fallbackGeneration'::text) = 'null'::jsonb) OR brewmdm_filevault_positive_bigint((data -> 'fallbackGeneration'::text))) AND ((data ->> 'reasonCode'::text) = ANY (ARRAY['user_locked_out'::text, 'device_recovery'::text, 'security_investigation'::text, 'other'::text])))
                        WHEN 'mdm.filevault.prk-shredded'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'prkGeneration'::text, 'reason'::text]) = '{}'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'prkGeneration'::text)) AND ((data ->> 'reason'::text) = ANY (ARRAY['confirmed_newer'::text, 'previous_expired'::text, 'erase_acknowledged'::text, 'retention_expired'::text, 'anomaly_resolved'::text])))
                        WHEN 'mdm.filevault.rotation-requested'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)))
                        WHEN 'mdm.filevault.rotation-completed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'toGeneration'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'toGeneration'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)) AND brewmdm_filevault_positive_bigint((data -> 'toGeneration'::text)))
                        WHEN 'mdm.filevault.rotation-failed'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'failure'::text]) AND ((data - ARRAY['schemaVersion'::text, 'rotationId'::text, 'fromGeneration'::text, 'failure'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'rotationId'::text)) = 'string'::text) AND ((data ->> 'rotationId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text) AND brewmdm_filevault_positive_bigint((data -> 'fromGeneration'::text)) AND ((data ->> 'failure'::text) = ANY (ARRAY['command_failed'::text, 'result_rejected'::text, 'expired'::text, 'enrolment_changed'::text, 'unknown_outcome'::text])))
                        WHEN 'mdm.filevault.escrow-anomaly'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = ANY (ARRAY['cross_device_replay'::text, 'third_prk'::text, 'unexpected_secret_key'::text, 'unbound_rotate_result'::text, 'reveal_burst'::text, 'decrypt_panic'::text])))
                        WHEN 'mdm.filevault.anomaly-resolved'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'anomalyAuditId'::text]) AND ((data - ARRAY['schemaVersion'::text, 'anomalyAuditId'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'anomalyAuditId'::text)) = 'string'::text) AND ((data ->> 'anomalyAuditId'::text) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'::text))
                        WHEN 'mdm.filevault.reveal-burst'::text THEN ((data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data ->> 'reason'::text) = 'reveal_burst'::text))
                        ELSE false
                    END) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.filevault.escrow-key-created'::text, 'mdm.filevault.escrow-key-rotated'::text, 'mdm.filevault.prk-escrowed'::text, 'mdm.filevault.prk-escrow-rejected'::text, 'mdm.filevault.prk-revealed'::text, 'mdm.filevault.prk-shredded'::text, 'mdm.filevault.rotation-requested'::text, 'mdm.filevault.rotation-completed'::text, 'mdm.filevault.rotation-failed'::text, 'mdm.filevault.escrow-anomaly'::text, 'mdm.filevault.anomaly-resolved'::text, 'mdm.filevault.reveal-burst'::text]))) AND (((event_type = 'mdm.profile.filevault-saved'::text) AND (((actor_user_id IS NOT NULL) AND (actor_device_id IS NULL) AND (subject_id IS NOT NULL) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND brewmdm_filevault_positive_bigint((data -> 'generation'::text)) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text]))) IS TRUE)) OR ((NOT (event_type = 'mdm.profile.filevault-saved'::text)) AND (((event_type <> ALL (ARRAY['mdm.enrolment-profile.issued'::text, 'mdm.enrolment.retired'::text])) AND (((event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text, 'mdm.profile.route-reselected'::text, 'mdm.profile.generation-retired'::text, 'mdm.profile.declarative-removal'::text])) AND (((subject_id IS NOT NULL) AND (actor_device_id IS NULL) AND ((event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text])) = (actor_user_id IS NOT NULL)) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) AND ((data - ARRAY['schemaVersion'::text, 'generation'::text, 'route'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'generation'::text)) = 'number'::text) AND ((data ->> 'generation'::text) ~ '^[1-9][0-9]{0,18}$'::text) AND (((data ->> 'generation'::text))::numeric <= ('9223372036854775807'::bigint)::numeric) AND ((data ->> 'route'::text) = ANY (ARRAY['imperative'::text, 'declarative'::text]))) IS TRUE)) OR ((NOT (event_type = ANY (ARRAY['mdm.profile.intent-saved'::text, 'mdm.profile.route-selected'::text, 'mdm.profile.pppc-saved'::text, 'mdm.profile.route-reselected'::text, 'mdm.profile.generation-retired'::text, 'mdm.profile.declarative-removal'::text]))) AND (((event_type <> ALL (ARRAY['mdm.declaration.saved'::text, 'mdm.declaration.assigned'::text, 'mdm.declaration.unassigned'::text, 'mdm.declarative.enablement-requested'::text, 'mdm.declarative.sync-requested'::text, 'device.enrollment.preauthorization.minted'::text, 'device.enrollment.preauthorization.listed'::text, 'device.enrollment.preauthorization.revoked'::text, 'device.enrollment.preauthorization.mint-refused'::text, 'device.enrollment.preauthorization.list-refused'::text, 'device.enrollment.preauthorization.revoke-refused'::text])) AND (((data = '{}'::jsonb) AND (event_type <> ALL (ARRAY['development.authentication.used'::text, 'device.authentication.anomaly'::text, 'device.retirement.completed'::text, 'device.update-ring.assigned'::text, 'diagnostics.levels.changed'::text, 'homebrew-inventory-observation-accepted'::text, 'homebrew.containment-recorded'::text, 'homebrew.containment-violation'::text, 'retention.maintenance.completed'::text, 'retention.policy.changed'::text, 'invitation.created'::text, 'invitation.accepted'::text, 'operation.schedule.materialized'::text, 'operation.schedule.failed'::text, 'operation.schedule.expired'::text, 'operation.target.terminal'::text, 'operation.target.dead-lettered'::text, 'mdm.enrolment.inactive'::text, 'mdm.push.routing-failure'::text, 'mdm.push-certificate.expiring'::text, 'mdm.push-certificate.rejected'::text, 'mdm.bootstrap-token.missing'::text, 'mdm.profile-removal.requested'::text]))) OR ((event_type = 'development.authentication.used'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'outcome'::text) AND ((data - 'outcome'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'outcome'::text)) = 'string'::text) AND ((data ->> 'outcome'::text) = ANY (ARRAY['accepted'::text, 'refused'::text]))) OR ((event_type = 'device.authentication.anomaly'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'anomalyClass'::text, 'ceremony'::text, 'expected'::text, 'observed'::text, 'disposition'::text, 'deviceId'::text, 'keyId'::text, 'challengeId'::text, 'operationId'::text]) AND ((data - ARRAY['schemaVersion'::text, 'anomalyClass'::text, 'ceremony'::text, 'expected'::text, 'observed'::text, 'disposition'::text, 'deviceId'::text, 'keyId'::text, 'challengeId'::text, 'operationId'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'deviceId'::text)) = 'string'::text) AND ((((data ->> 'deviceId'::text))::uuid)::text = (data ->> 'deviceId'::text)) AND (((data ->> 'deviceId'::text))::uuid = subject_id) AND (jsonb_typeof((data -> 'keyId'::text)) = 'string'::text) AND ((((data ->> 'keyId'::text))::uuid)::text = (data ->> 'keyId'::text)) AND ((((data ->> 'anomalyClass'::text) = 'session-challenge-unbound'::text) AND ((data ->> 'ceremony'::text) = 'device-session'::text) AND ((data ->> 'expected'::text) = 'challenge-bound-to-device-key'::text) AND ((data ->> 'observed'::text) = 'challenge-not-bound-to-device-key'::text)) OR (((data ->> 'anomalyClass'::text) = 'session-challenge-terminal'::text) AND ((data ->> 'ceremony'::text) = 'device-session'::text) AND ((data ->> 'expected'::text) = 'challenge-pending'::text) AND ((data ->> 'observed'::text) = 'challenge-terminal'::text)) OR (((data ->> 'anomalyClass'::text) = 'session-challenge-expired'::text) AND ((data ->> 'ceremony'::text) = 'device-session'::text) AND ((data ->> 'expected'::text) = 'challenge-unexpired'::text) AND ((data ->> 'observed'::text) = 'challenge-expired'::text)) OR (((data ->> 'anomalyClass'::text) = 'session-challenge-state-invalid'::text) AND ((data ->> 'ceremony'::text) = 'device-session'::text) AND ((data ->> 'expected'::text) = 'challenge-state-valid'::text) AND ((data ->> 'observed'::text) = 'challenge-state-invalid'::text)) OR (((data ->> 'anomalyClass'::text) = 'session-proof-verification-failed'::text) AND ((data ->> 'ceremony'::text) = 'device-session'::text) AND ((data ->> 'expected'::text) = 'proof-valid'::text) AND ((data ->> 'observed'::text) = 'proof-invalid'::text)) OR (((data ->> 'anomalyClass'::text) = 'rotation-current-proof-verification-failed'::text) AND ((data ->> 'ceremony'::text) = 'device-key-rotation'::text) AND ((data ->> 'expected'::text) = 'current-key-proof-valid'::text) AND ((data ->> 'observed'::text) = 'current-key-proof-invalid'::text)) OR (((data ->> 'anomalyClass'::text) = 'rotation-proposed-proof-verification-failed'::text) AND ((data ->> 'ceremony'::text) = 'device-key-rotation'::text) AND ((data ->> 'expected'::text) = 'proposed-key-proof-valid'::text) AND ((data ->> 'observed'::text) = 'proposed-key-proof-invalid'::text)) OR (((data ->> 'anomalyClass'::text) = 'rotation-proofs-verification-failed'::text) AND ((data ->> 'ceremony'::text) = 'device-key-rotation'::text) AND ((data ->> 'expected'::text) = 'current-and-proposed-key-proofs-valid'::text) AND ((data ->> 'observed'::text) = 'current-and-proposed-key-proofs-invalid'::text))) AND ((data ->> 'disposition'::text) = ANY (ARRAY['refused'::text, 'tolerated'::text])) AND (((data ->> 'disposition'::text) <> 'tolerated'::text) OR ((data ->> 'anomalyClass'::text) = 'session-challenge-expired'::text)) AND ((((data ->> 'ceremony'::text) = 'device-session'::text) AND (jsonb_typeof((data -> 'challengeId'::text)) = 'string'::text) AND ((((data ->> 'challengeId'::text))::uuid)::text = (data ->> 'challengeId'::text)) AND ((data -> 'operationId'::text) = 'null'::jsonb)) OR (((data ->> 'ceremony'::text) = 'device-key-rotation'::text) AND (jsonb_typeof((data -> 'operationId'::text)) = 'string'::text) AND ((((data ->> 'operationId'::text))::uuid)::text = (data ->> 'operationId'::text)) AND ((data -> 'challengeId'::text) = 'null'::jsonb)))) OR ((event_type = 'device.retirement.completed'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'retiredCount'::text) AND ((data - 'retiredCount'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'retiredCount'::text)) = 'number'::text) AND (((data ->> 'retiredCount'::text))::bigint > 0)) OR ((event_type = 'device.update-ring.assigned'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'ring'::text) AND ((data - 'ring'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'ring'::text)) = 'string'::text) AND ((data ->> 'ring'::text) = ANY (ARRAY['canary'::text, 'early'::text, 'broad'::text]))) OR ((event_type = 'diagnostics.levels.changed'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['scope'::text, 'mutation'::text]) AND ((data - ARRAY['scope'::text, 'mutation'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'scope'::text)) = 'string'::text) AND (jsonb_typeof((data -> 'mutation'::text)) = 'string'::text) AND ((data ->> 'mutation'::text) = ANY (ARRAY['set'::text, 'cleared'::text])) AND ((((data ->> 'scope'::text) = 'fleet'::text) AND (subject_id IS NULL)) OR (((data ->> 'scope'::text) = ANY (ARRAY['device'::text, 'group'::text])) AND (subject_id IS NOT NULL)))) OR ((event_type = 'homebrew-inventory-observation-accepted'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'receiptId'::text, 'collectedAt'::text, 'acceptedAt'::text, 'projectionOutcome'::text]) AND ((data - ARRAY['schemaVersion'::text, 'receiptId'::text, 'collectedAt'::text, 'acceptedAt'::text, 'projectionOutcome'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'receiptId'::text)) = 'string'::text) AND (((data ->> 'receiptId'::text))::uuid IS NOT NULL) AND (jsonb_typeof((data -> 'collectedAt'::text)) = 'string'::text) AND (((data ->> 'collectedAt'::text))::timestamp with time zone IS NOT NULL) AND (jsonb_typeof((data -> 'acceptedAt'::text)) = 'string'::text) AND (((data ->> 'acceptedAt'::text))::timestamp with time zone = occurred_at) AND (jsonb_typeof((data -> 'projectionOutcome'::text)) = 'string'::text) AND ((data ->> 'projectionOutcome'::text) = ANY (ARRAY['baseline'::text, 'advanced-changed'::text, 'advanced-unchanged'::text, 'out-of-order'::text]))) OR ((event_type = ANY (ARRAY['homebrew.containment-recorded'::text, 'homebrew.containment-violation'::text])) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['executionId'::text, 'outcome'::text]) AND ((data - ARRAY['executionId'::text, 'outcome'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'executionId'::text)) = 'string'::text) AND (((data ->> 'executionId'::text))::uuid IS NOT NULL) AND (jsonb_typeof((data -> 'outcome'::text)) = 'string'::text) AND (((event_type = 'homebrew.containment-violation'::text) AND ((data ->> 'outcome'::text) = ANY (ARRAY['containment-breach'::text, 'containment-unknown'::text]))) OR ((event_type = 'homebrew.containment-recorded'::text) AND ((data ->> 'outcome'::text) = ANY (ARRAY['policy-unavailable-or-corrupt'::text, 'target-denied'::text, 'prediction-unavailable-or-ambiguous'::text, 'predicted-member-denied'::text, 'pre-state-changed'::text, 'executed-contained'::text, 'executed-with-admitted-divergence'::text, 'execution-failed-contained'::text]))))) OR ((event_type = 'retention.maintenance.completed'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'runId'::text, 'class'::text, 'cutoffAt'::text, 'affectedCount'::text, 'completedAt'::text]) AND ((data - ARRAY['schemaVersion'::text, 'runId'::text, 'class'::text, 'cutoffAt'::text, 'affectedCount'::text, 'completedAt'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'runId'::text)) = 'string'::text) AND ((((data ->> 'runId'::text))::uuid)::text = (data ->> 'runId'::text)) AND (jsonb_typeof((data -> 'class'::text)) = 'string'::text) AND ((data ->> 'class'::text) = ANY (ARRAY['raw-inventory-evidence'::text, 'normalized-inventory-history'::text, 'audit-events'::text, 'transient-auth-device-state'::text, 'ade-minimum-refusals'::text, 'command-output'::text, 'operation-delivery-attempts'::text, 'operations'::text])) AND (jsonb_typeof((data -> 'cutoffAt'::text)) = 'string'::text) AND ((data ->> 'cutoffAt'::text) ~ 'Z$'::text) AND (((data ->> 'cutoffAt'::text))::timestamp with time zone IS NOT NULL) AND (jsonb_typeof((data -> 'affectedCount'::text)) = 'number'::text) AND (((data ->> 'affectedCount'::text))::bigint >= 0) AND (jsonb_typeof((data -> 'completedAt'::text)) = 'string'::text) AND ((data ->> 'completedAt'::text) ~ 'Z$'::text) AND (((data ->> 'completedAt'::text))::timestamp with time zone = occurred_at) AND (((data ->> 'cutoffAt'::text))::timestamp with time zone <= ((data ->> 'completedAt'::text))::timestamp with time zone)) OR ((event_type = 'retention.policy.changed'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'revision'::text) AND ((data - 'revision'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'revision'::text)) = 'number'::text) AND (((data ->> 'revision'::text))::numeric = trunc(((data ->> 'revision'::text))::numeric)) AND ((((data ->> 'revision'::text))::numeric >= (1)::numeric) AND (((data ->> 'revision'::text))::numeric <= '18446744073709551615'::numeric))) OR ((event_type = 'invitation.created'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'role'::text) AND ((data - 'role'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'role'::text)) = 'string'::text) AND ((data ->> 'role'::text) = ANY (ARRAY['owner'::text, 'admin'::text, 'operator'::text, 'auditor'::text]))) OR ((event_type = 'invitation.accepted'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['invitationId'::text, 'role'::text]) AND ((data - ARRAY['invitationId'::text, 'role'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'invitationId'::text)) = 'string'::text) AND ((((data ->> 'invitationId'::text))::uuid)::text = (data ->> 'invitationId'::text)) AND (jsonb_typeof((data -> 'role'::text)) = 'string'::text) AND ((data ->> 'role'::text) = ANY (ARRAY['owner'::text, 'admin'::text, 'operator'::text, 'auditor'::text]))) OR ((event_type = 'operation.schedule.materialized'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'operationId'::text) AND ((data - 'operationId'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'operationId'::text)) = 'string'::text) AND ((((data ->> 'operationId'::text))::uuid)::text = (data ->> 'operationId'::text))) OR ((event_type = ANY (ARRAY['operation.schedule.failed'::text, 'operation.schedule.expired'::text])) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'reason'::text) AND ((data - 'reason'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'reason'::text)) = 'string'::text) AND (((event_type = 'operation.schedule.failed'::text) AND ((data ->> 'reason'::text) = ANY (ARRAY['creator-authority-unavailable'::text, 'materialization-conflict'::text]))) OR ((event_type = 'operation.schedule.expired'::text) AND ((data ->> 'reason'::text) = 'window-expired'::text)))) OR ((event_type = 'operation.target.terminal'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['operationId'::text, 'targetState'::text, 'terminalDisposition'::text]) AND ((data - ARRAY['operationId'::text, 'targetState'::text, 'terminalDisposition'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'operationId'::text)) = 'string'::text) AND ((((data ->> 'operationId'::text))::uuid)::text = (data ->> 'operationId'::text)) AND (jsonb_typeof((data -> 'targetState'::text)) = 'string'::text) AND ((data ->> 'targetState'::text) = ANY (ARRAY['cancelled'::text, 'expired'::text, 'succeeded'::text, 'failed'::text, 'target-authority-revoked'::text])) AND (jsonb_typeof((data -> 'terminalDisposition'::text)) = 'string'::text) AND ((data ->> 'terminalDisposition'::text) = ANY (ARRAY['attempts-exhausted'::text, 'authority-revoked'::text, 'authority-revoked-postcondition-unavailable'::text, 'cancelled'::text, 'expired'::text, 'failed'::text, 'lease-lost'::text, 'policy-changed'::text, 'policy-unavailable'::text, 'succeeded'::text]))) OR ((event_type = 'operation.target.dead-lettered'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['operationId'::text, 'deliveryAttemptId'::text, 'terminalDisposition'::text]) AND ((data - ARRAY['operationId'::text, 'deliveryAttemptId'::text, 'terminalDisposition'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'operationId'::text)) = 'string'::text) AND ((((data ->> 'operationId'::text))::uuid)::text = (data ->> 'operationId'::text)) AND (jsonb_typeof((data -> 'deliveryAttemptId'::text)) = 'string'::text) AND ((((data ->> 'deliveryAttemptId'::text))::uuid)::text = (data ->> 'deliveryAttemptId'::text)) AND (jsonb_typeof((data -> 'terminalDisposition'::text)) = 'string'::text) AND ((data ->> 'terminalDisposition'::text) = 'attempts-exhausted'::text)) OR ((event_type = 'mdm.profile-removal.requested'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['payloadIdentifier'::text, 'commandUuid'::text]) AND ((data - ARRAY['payloadIdentifier'::text, 'commandUuid'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'payloadIdentifier'::text)) = 'string'::text) AND ((octet_length((data ->> 'payloadIdentifier'::text)) >= 1) AND (octet_length((data ->> 'payloadIdentifier'::text)) <= 1024)) AND (jsonb_typeof((data -> 'commandUuid'::text)) = 'string'::text) AND ((((data ->> 'commandUuid'::text))::uuid)::text = (data ->> 'commandUuid'::text))) OR ((event_type = 'mdm.enrolment.inactive'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'inactivityStartedAt'::text) AND ((data - 'inactivityStartedAt'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'inactivityStartedAt'::text)) = 'string'::text) AND ((data ->> 'inactivityStartedAt'::text) ~ 'Z$'::text) AND (((data ->> 'inactivityStartedAt'::text))::timestamp with time zone IS NOT NULL) AND (((data ->> 'inactivityStartedAt'::text))::timestamp with time zone <= occurred_at)) OR ((event_type = 'mdm.bootstrap-token.missing'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ? 'missingSince'::text) AND ((data - 'missingSince'::text) = '{}'::jsonb) AND (jsonb_typeof((data -> 'missingSince'::text)) = 'string'::text) AND ((data ->> 'missingSince'::text) ~ 'Z$'::text) AND (((data ->> 'missingSince'::text))::timestamp with time zone IS NOT NULL) AND (((data ->> 'missingSince'::text))::timestamp with time zone <= occurred_at)) OR ((event_type = 'mdm.push.routing-failure'::text) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['topic'::text, 'tokenUpdateTally'::text]) AND ((data - ARRAY['topic'::text, 'tokenUpdateTally'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'topic'::text)) = 'string'::text) AND ((data ->> 'topic'::text) <> ''::text) AND (jsonb_typeof((data -> 'tokenUpdateTally'::text)) = 'number'::text) AND (((data ->> 'tokenUpdateTally'::text))::bigint >= 1)) OR ((event_type = ANY (ARRAY['mdm.push-certificate.expiring'::text, 'mdm.push-certificate.rejected'::text])) AND (jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['expiresAt'::text, 'cause'::text]) AND ((data - ARRAY['expiresAt'::text, 'cause'::text]) = '{}'::jsonb) AND (jsonb_typeof((data -> 'expiresAt'::text)) = 'string'::text) AND ((data ->> 'expiresAt'::text) ~ 'Z$'::text) AND (((data ->> 'expiresAt'::text))::timestamp with time zone IS NOT NULL) AND (jsonb_typeof((data -> 'cause'::text)) = 'string'::text) AND (((event_type = 'mdm.push-certificate.expiring'::text) AND ((data ->> 'cause'::text) = 'renewal-window'::text)) OR ((event_type = 'mdm.push-certificate.rejected'::text) AND ((data ->> 'cause'::text) = 'provider-rejected'::text)))))) OR ((event_type = 'mdm.declaration.saved'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'declarationId'::text, 'revisionId'::text, 'serverToken'::text]) AND ((data - ARRAY['schemaVersion'::text, 'declarationId'::text, 'revisionId'::text, 'serverToken'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'declarationId'::text)) = 'string'::text) AND ((((data ->> 'declarationId'::text))::uuid)::text = (data ->> 'declarationId'::text)) AND (((data ->> 'declarationId'::text))::uuid <> '00000000-0000-0000-0000-000000000000'::uuid) AND (jsonb_typeof((data -> 'revisionId'::text)) = 'string'::text) AND ((((data ->> 'revisionId'::text))::uuid)::text = (data ->> 'revisionId'::text)) AND (((data ->> 'revisionId'::text))::uuid <> '00000000-0000-0000-0000-000000000000'::uuid) AND (jsonb_typeof((data -> 'serverToken'::text)) = 'string'::text) AND ((data ->> 'serverToken'::text) ~ '^[0-9a-f]{64}$'::text)) IS TRUE)) OR ((event_type = ANY (ARRAY['mdm.declaration.assigned'::text, 'mdm.declaration.unassigned'::text])) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'declarationId'::text]) AND ((data - ARRAY['schemaVersion'::text, 'declarationId'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'declarationId'::text)) = 'string'::text) AND ((((data ->> 'declarationId'::text))::uuid)::text = (data ->> 'declarationId'::text)) AND (((data ->> 'declarationId'::text))::uuid <> '00000000-0000-0000-0000-000000000000'::uuid)) IS TRUE)) OR ((event_type = 'mdm.declarative.enablement-requested'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'commandUuid'::text, 'declarationsToken'::text, 'newlyEnabled'::text, 'irreversible'::text]) AND ((data - ARRAY['schemaVersion'::text, 'commandUuid'::text, 'declarationsToken'::text, 'newlyEnabled'::text, 'irreversible'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'commandUuid'::text)) = 'string'::text) AND ((((data ->> 'commandUuid'::text))::uuid)::text = (data ->> 'commandUuid'::text)) AND (((data ->> 'commandUuid'::text))::uuid <> '00000000-0000-0000-0000-000000000000'::uuid) AND (jsonb_typeof((data -> 'declarationsToken'::text)) = 'string'::text) AND ((data ->> 'declarationsToken'::text) ~ '^[0-9a-f]{64}$'::text) AND (jsonb_typeof((data -> 'newlyEnabled'::text)) = 'boolean'::text) AND ((data -> 'irreversible'::text) = 'true'::jsonb)) IS TRUE)) OR ((event_type = 'mdm.declarative.sync-requested'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'commandUuid'::text, 'declarationsToken'::text]) AND ((data - ARRAY['schemaVersion'::text, 'commandUuid'::text, 'declarationsToken'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'commandUuid'::text)) = 'string'::text) AND ((((data ->> 'commandUuid'::text))::uuid)::text = (data ->> 'commandUuid'::text)) AND (((data ->> 'commandUuid'::text))::uuid <> '00000000-0000-0000-0000-000000000000'::uuid) AND (jsonb_typeof((data -> 'declarationsToken'::text)) = 'string'::text) AND ((data ->> 'declarationsToken'::text) ~ '^[0-9a-f]{64}$'::text)) IS TRUE)) OR ((event_type = 'device.enrollment.preauthorization.minted'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'batchId'::text]) AND ((data - ARRAY['schemaVersion'::text, 'batchId'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'batchId'::text)) = 'string'::text) AND ((((data ->> 'batchId'::text))::uuid)::text = (data ->> 'batchId'::text)) AND (((data ->> 'batchId'::text))::uuid <> '00000000-0000-0000-0000-000000000000'::uuid)) IS TRUE)) OR ((event_type = 'device.enrollment.preauthorization.listed'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'resultCount'::text]) AND ((data - ARRAY['schemaVersion'::text, 'resultCount'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'resultCount'::text)) = 'number'::text) AND (((data ->> 'resultCount'::text))::numeric = trunc(((data ->> 'resultCount'::text))::numeric)) AND ((((data ->> 'resultCount'::text))::numeric >= (0)::numeric) AND (((data ->> 'resultCount'::text))::numeric <= (500)::numeric))) IS TRUE)) OR ((event_type = 'device.enrollment.preauthorization.revoked'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'priorState'::text]) AND ((data - ARRAY['schemaVersion'::text, 'priorState'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'priorState'::text)) = 'string'::text) AND ((data ->> 'priorState'::text) = ANY (ARRAY['active'::text, 'reserved'::text]))) IS TRUE)) OR ((event_type = 'device.enrollment.preauthorization.mint-refused'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'reason'::text)) = 'string'::text) AND ((data ->> 'reason'::text) = ANY (ARRAY['authority-refused'::text, 'target-group-not-found'::text, 'target-group-unavailable'::text, 'expiry-refused'::text]))) IS TRUE)) OR ((event_type = 'device.enrollment.preauthorization.list-refused'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND ((data -> 'reason'::text) = '"authority-refused"'::jsonb)) IS TRUE)) OR ((event_type = 'device.enrollment.preauthorization.revoke-refused'::text) AND (((jsonb_typeof(data) = 'object'::text) AND (data ?& ARRAY['schemaVersion'::text, 'reason'::text]) AND ((data - ARRAY['schemaVersion'::text, 'reason'::text]) = '{}'::jsonb) AND ((data -> 'schemaVersion'::text) = '1'::jsonb) AND (jsonb_typeof((data -> 'reason'::text)) = 'string'::text) AND ((data ->> 'reason'::text) = ANY (ARRAY['authority-refused'::text, 'authorization-not-found'::text, 'terminal-state'::text]))) IS TRUE)))))) OR (event_type = ANY (ARRAY['mdm.enrolment-profile.issued'::text, 'mdm.enrolment.retired'::text])))))))))))) OR (event_type = 'mdm.remote-operation.requested'::text))
                END) OR (event_type = ANY (ARRAY['mdm.return-to-service.answered'::text, 'mdm.return-to-service.voided'::text])))) OR (event_type = ANY (ARRAY['mdm.lost-mode.requested'::text, 'mdm.location.read'::text])))) OR (event_type = 'fleet-config.resource.applied'::text) OR ((event_type = 'policy.activated'::text) AND (data <> '{}'::jsonb)))
            END
        END
    END
END
) END
) END
) END
) END) END
) END
) END
) END
) END
) END
) END) END
) END
) END
) END
) END
) END) END) END
) END
) END) END) END) END) END) END) END) END) END) END
) END
) END) END) END) END) END
) END
) END
) END
) END
) END
) NOT VALID;

ALTER TABLE audit_events ADD CONSTRAINT audit_events_device_erased_check CHECK (
    event_type <> 'device.erased' OR (
        actor_user_id IS NOT NULL
        AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_device_id IS NULL
        AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data) = 'object'
        AND data ?& ARRAY['schemaVersion', 'serialNumber']
        AND data - ARRAY['schemaVersion', 'serialNumber'] = '{}'::jsonb
        AND data -> 'schemaVersion' = '1'::jsonb
        AND (jsonb_typeof(data -> 'serialNumber') = 'null'
            OR (jsonb_typeof(data -> 'serialNumber') = 'string' AND data ->> 'serialNumber' <> ''))
    ) IS TRUE
) NOT VALID;

-- #340: rotate a FileVault recovery key after reveal, by Owner setting.
-- The first reveal of the current key starts the rotate-after-reveal timer. It
-- resets whenever the current key changes. A timestamp only: no key material.
ALTER TABLE mdm_filevault_status
    ADD COLUMN first_revealed_at timestamptz CHECK (first_revealed_at IS NULL OR isfinite(first_revealed_at));
GRANT UPDATE (first_revealed_at) ON mdm_filevault_status TO brewmdm_app;

-- A third requester: the server acting on the Owner's rotate-after-reveal setting. The existing
-- mdm_filevault_rotations_requester_check (owner iff requested_by) is unchanged.
ALTER TABLE mdm_filevault_rotations DROP CONSTRAINT mdm_filevault_rotations_requested_source_check;
ALTER TABLE mdm_filevault_rotations ADD CONSTRAINT mdm_filevault_rotations_requested_source_check
    CHECK (requested_source IN ('owner', 'schedule', 'after-reveal'));

-- The after-reveal sweep spaces refused devices like the schedule sweep.
ALTER TABLE mdm_filevault_rotation_sweep_marks DROP CONSTRAINT mdm_filevault_rotation_sweep_marks_sweep_check;
ALTER TABLE mdm_filevault_rotation_sweep_marks ADD CONSTRAINT mdm_filevault_rotation_sweep_marks_sweep_check
    CHECK (sweep IN ('schedule', 'alarm', 'after-reveal'));

-- mdm.filevault.rotation-scheduled gains a second closed shape: reason "after-reveal" in place of
-- intervalMonths. Restated from fragment 000000001096; the other two events are unchanged.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_filevault_rotation_schedule_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_filevault_rotation_schedule_check CHECK (
    event_type NOT IN ('mdm.filevault.rotation-schedule-set', 'mdm.filevault.rotation-scheduled', 'mdm.filevault.rotation-alarm') OR ((
        actor_device_id IS NULL
        AND jsonb_typeof(data) = 'object'
        AND (data -> 'schemaVersion') = '1'::jsonb
        AND CASE event_type
            -- An Owner set or cleared the interval of one FileVault document.
            WHEN 'mdm.filevault.rotation-schedule-set' THEN
                actor_user_id IS NOT NULL
                AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND subject_id IS NULL
                AND (data ?& ARRAY['schemaVersion', 'documentId', 'intervalMonths'])
                AND ((data - ARRAY['schemaVersion', 'documentId', 'intervalMonths']) = '{}'::jsonb)
                AND jsonb_typeof(data -> 'documentId') = 'string'
                AND (data ->> 'documentId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND ((data -> 'intervalMonths') = 'null'::jsonb OR brewmdm_filevault_positive_bigint(data -> 'intervalMonths'))
            -- The server queued a due rotation, on a schedule or after a reveal; the subject is the device.
            WHEN 'mdm.filevault.rotation-scheduled' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data -> 'rotationId') = 'string'
                AND (data ->> 'rotationId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND brewmdm_filevault_positive_bigint(data -> 'fromGeneration')
                AND (
                    ((data ?& ARRAY['schemaVersion', 'rotationId', 'fromGeneration', 'intervalMonths'])
                        AND ((data - ARRAY['schemaVersion', 'rotationId', 'fromGeneration', 'intervalMonths']) = '{}'::jsonb)
                        AND brewmdm_filevault_positive_bigint(data -> 'intervalMonths'))
                    OR ((data ?& ARRAY['schemaVersion', 'rotationId', 'fromGeneration', 'reason'])
                        AND ((data - ARRAY['schemaVersion', 'rotationId', 'fromGeneration', 'reason']) = '{}'::jsonb)
                        AND jsonb_typeof(data -> 'reason') = 'string'
                        AND (data ->> 'reason') = 'after-reveal')
                )
            -- A scheduled rotation is overdue or a scheduled attempt failed.
            WHEN 'mdm.filevault.rotation-alarm' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND (data ?& ARRAY['schemaVersion', 'reason', 'enrolmentId', 'intervalMonths'])
                AND ((data - ARRAY['schemaVersion', 'reason', 'enrolmentId', 'intervalMonths']) = '{}'::jsonb)
                AND (data ->> 'reason') IN ('missed', 'failed')
                AND jsonb_typeof(data -> 'enrolmentId') = 'string'
                AND (data ->> 'enrolmentId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND brewmdm_filevault_positive_bigint(data -> 'intervalMonths')
            ELSE false
        END
    ) IS TRUE)
) NOT VALID;

-- #2941: mdm_retired_device_channels is the channel's current retirement. The
-- Authenticate of a freshly issued, non-ADE profile identity (unbound, from a
-- lineage no retirement covers) moves that row here in the same transaction and
-- revokes every identity the retirement named. The retirement receipt, its
-- lineages, identities and enrolment members stay as history. Nothing deletes
-- from this table; the application role may only insert.
CREATE TABLE mdm_device_channel_reinstatements (
    retirement_id uuid PRIMARY KEY REFERENCES mdm_enrolment_retirement_receipts(id),
    device_channel_id varchar(255) NOT NULL REFERENCES mdm_devices(device_channel_id),
    retired_at timestamptz NOT NULL,
    reinstated_at timestamptz NOT NULL CHECK (isfinite(reinstated_at)),
    challenge_sha256 bytea NOT NULL REFERENCES mdm_issued_profile_rights(challenge_sha256) CHECK (octet_length(challenge_sha256) = 32),
    certificate_sha256 bytea NOT NULL REFERENCES mdm_scep_identities(certificate_sha256) CHECK (octet_length(certificate_sha256) = 32)
);
CREATE INDEX mdm_device_channel_reinstatements_channel_idx ON mdm_device_channel_reinstatements (device_channel_id);

REVOKE ALL ON mdm_device_channel_reinstatements FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_device_channel_reinstatements TO brewmdm_app;
-- The tombstone row moves to the table above; only the Authenticate owner
-- deletes it, under the device-channel advisory lock retirement also holds.
GRANT DELETE ON mdm_retired_device_channels TO brewmdm_app;

-- #295: observed Shared iPad mode. The application role holds no UPDATE
-- privilege on mdm_devices.shared_ipad; it calls this definer function with the
-- device-channel DeviceInformation IsMultiUser answer, and the function marks
-- only an iPad. A new authentication generation, or a device that stops being
-- an iPad, clears the mode.
CREATE FUNCTION record_mdm_shared_ipad_mode(target_device_channel_id text, reported_multi_user boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 UPDATE public.mdm_devices device
 SET shared_ipad=(reported_multi_user AND device.platform IS NOT DISTINCT FROM 'ios' AND device.model_family IS NOT DISTINCT FROM 'iPad')
 WHERE device.device_channel_id=target_device_channel_id
   AND device.shared_ipad IS DISTINCT FROM (reported_multi_user AND device.platform IS NOT DISTINCT FROM 'ios' AND device.model_family IS NOT DISTINCT FROM 'iPad');
END;
$$;
REVOKE ALL ON FUNCTION record_mdm_shared_ipad_mode(text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION record_mdm_shared_ipad_mode(text, boolean) TO brewmdm_app;

-- Shared iPad mode belongs to one authentication generation, as ADE provenance
-- does in 000000001033: a new Authenticate clears it until the next
-- DeviceInformation answer. A platform or model-family update that leaves the
-- device no longer an iPad clears it too, so the existing shared_ipad platform
-- check never refuses that update.
CREATE FUNCTION clear_mdm_shared_ipad_mode() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 NEW.shared_ipad := false;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION clear_mdm_shared_ipad_mode() FROM PUBLIC;
CREATE TRIGGER mdm_devices_shared_ipad_clear BEFORE UPDATE OF authentication_generation, platform, model_family ON mdm_devices
FOR EACH ROW WHEN (NEW.shared_ipad AND (OLD.authentication_generation IS DISTINCT FROM NEW.authentication_generation
    OR NEW.platform IS DISTINCT FROM 'ios' OR NEW.model_family IS DISTINCT FROM 'iPad'))
EXECUTE FUNCTION clear_mdm_shared_ipad_mode();

-- #2915 AC3: the Settings producer also admits the Bluetooth item.
-- #295: it also admits the SharedDeviceConfiguration item and the LogOutUser and
-- DeleteUser commands. Receipts and audit stay value-free: a Settings row names
-- its item only, and no row names a setting value or user name. Existing rows
-- satisfy both widened checks. The audit check is added NOT VALID, as
-- 000000001135 added it.
ALTER TABLE mdm_settings_command_receipts DROP CONSTRAINT mdm_settings_command_receipt_check;
ALTER TABLE mdm_settings_command_receipts ADD CONSTRAINT mdm_settings_command_receipt_check CHECK ((
    jsonb_typeof(convert_from(response_json,'UTF8')::jsonb) = 'object'
    AND convert_from(response_json,'UTF8')::jsonb ?& ARRAY['enrolmentId','commandUuid','command','item','state','requestedAt']
    AND convert_from(response_json,'UTF8')::jsonb - ARRAY['enrolmentId','commandUuid','command','item','state','requestedAt'] = '{}'::jsonb
    AND (
        ((convert_from(response_json,'UTF8')::jsonb)->>'command' = 'Settings'
            AND jsonb_typeof((convert_from(response_json,'UTF8')::jsonb)->'item') = 'string'
            AND (convert_from(response_json,'UTF8')::jsonb)->>'item' IN ('DataRoaming','PersonalHotspot','DeviceName','TimeZone','Wallpaper','Bluetooth','SharedDeviceConfiguration'))
        OR ((convert_from(response_json,'UTF8')::jsonb)->>'command' IN ('RefreshCellularPlans','ClearRestrictionsPassword','LogOutUser','DeleteUser')
            AND (convert_from(response_json,'UTF8')::jsonb)->'item' = 'null'::jsonb)
    )
    AND (convert_from(response_json,'UTF8')::jsonb)->>'state' = 'queued'
    AND jsonb_typeof((convert_from(response_json,'UTF8')::jsonb)->'enrolmentId') = 'string'
    AND ((convert_from(response_json,'UTF8')::jsonb)->>'enrolmentId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    AND (convert_from(response_json,'UTF8')::jsonb)->>'enrolmentId' <> '00000000-0000-0000-0000-000000000000'
    AND jsonb_typeof((convert_from(response_json,'UTF8')::jsonb)->'commandUuid') = 'string'
    AND ((convert_from(response_json,'UTF8')::jsonb)->>'commandUuid') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    AND (convert_from(response_json,'UTF8')::jsonb)->>'commandUuid' <> '00000000-0000-0000-0000-000000000000'
    AND jsonb_typeof((convert_from(response_json,'UTF8')::jsonb)->'requestedAt') = 'string'
    AND ((convert_from(response_json,'UTF8')::jsonb)->>'requestedAt')::timestamptz = created_at
) IS TRUE);

ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_settings_command_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_settings_command_check CHECK (
    event_type <> 'mdm.settings-command.requested' OR (
        actor_user_id IS NOT NULL AND actor_user_id <> '00000000-0000-0000-0000-000000000000'
        AND actor_device_id IS NULL AND subject_id IS NOT NULL AND subject_id <> '00000000-0000-0000-0000-000000000000'
        AND jsonb_typeof(data) = 'object'
        AND data ?& ARRAY['schemaVersion','commandUuid','command','item']
        AND data - ARRAY['schemaVersion','commandUuid','command','item'] = '{}'::jsonb
        AND data->'schemaVersion' = '1'::jsonb
        AND jsonb_typeof(data->'commandUuid') = 'string'
        AND data->>'commandUuid' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND data->>'commandUuid' <> '00000000-0000-0000-0000-000000000000'
        AND (
            (data->>'command' = 'Settings' AND jsonb_typeof(data->'item') = 'string'
                AND data->>'item' IN ('DataRoaming','PersonalHotspot','DeviceName','TimeZone','Wallpaper','Bluetooth','SharedDeviceConfiguration'))
            OR (data->>'command' IN ('RefreshCellularPlans','ClearRestrictionsPassword','LogOutUser','DeleteUser') AND data->'item' = 'null'::jsonb)
        )
    ) IS TRUE
) NOT VALID;

-- #3338: Apps and Books installs from assignments.
CREATE TABLE mdm_apps_books_asset_bundles (
    adam_id text PRIMARY KEY CHECK (adam_id <> ''),
    bundle_identifier text NOT NULL CHECK (bundle_identifier ~ '^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$' AND length(bundle_identifier) <= 155),
    store_name text CHECK (store_name <> ''),
    store_kind text CHECK (store_kind <> ''),
    verified_at timestamptz NOT NULL CHECK (isfinite(verified_at))
);

-- One row per device enrolment an assignment reaches: the install intent and its
-- outcome. Group membership creates rows, so a device that joins a group later
-- gets one on the next pass. A row never records installation: on the command
-- route the outcome is read from the queued command (acknowledged means the
-- device accepted InstallApplication, not that inventory shows the app); on the
-- declaration route declaration_id names the app.managed configuration
-- published for this install, and the outcome is read from the device's
-- app.managed.list status for it. A row takes one route only. Rows are retired
-- with retired_at when the device leaves the assignment's groups or the
-- assignment is removed. Retiring never releases the licence; on the command
-- route it does not uninstall the app, and on the declaration route the
-- declaration is withdrawn, which Apple treats as removing the app.
CREATE TABLE mdm_apps_books_installs (
    id uuid PRIMARY KEY,
    unit_id uuid NOT NULL REFERENCES mdm_apps_books_units (id),
    adam_id text NOT NULL CHECK (adam_id <> ''),
    pricing_param text NOT NULL CHECK (pricing_param <> ''),
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments (id),
    serial_number text NOT NULL CHECK (serial_number <> ''),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    waiting_reason text CHECK (waiting_reason <> ''),
    refusal text CHECK (refusal IN ('licence-rejected', 'licence-failed')),
    queue_id uuid UNIQUE REFERENCES mdm_enrolment_queue (id) ON DELETE SET NULL,
    queued_at timestamptz,
    retired_at timestamptz,
    declaration_id uuid UNIQUE REFERENCES mdm_declarations (id),
    declared_at timestamptz,
    CHECK (queue_id IS NULL OR queued_at IS NOT NULL),
    CHECK (declaration_id IS NULL OR declared_at IS NOT NULL),
    CHECK (declaration_id IS NULL OR (queue_id IS NULL AND queued_at IS NULL AND refusal IS NULL)),
    CHECK (refusal IS NULL OR queue_id IS NULL),
    CHECK (retired_at IS NULL OR retired_at >= created_at)
);
CREATE UNIQUE INDEX mdm_apps_books_installs_active_idx
    ON mdm_apps_books_installs (unit_id, adam_id, pricing_param, enrolment_id) WHERE retired_at IS NULL;
CREATE INDEX mdm_apps_books_installs_enrolment_idx
    ON mdm_apps_books_installs (enrolment_id) WHERE retired_at IS NULL;

REVOKE ALL ON mdm_apps_books_asset_bundles, mdm_apps_books_installs FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_apps_books_asset_bundles, mdm_apps_books_installs TO brewmdm_app;
GRANT UPDATE (waiting_reason, refusal, queue_id, queued_at, retired_at, declaration_id, declared_at) ON mdm_apps_books_installs TO brewmdm_app;

-- #1580: latest reviewed upstream release observation for each shipped
-- catalogue title. One row per title definition, advanced before the fetch so a
-- lost process cannot replay an admitted check. A failed check keeps the last
-- observed version; it never grants approval or touches a revision.
CREATE TABLE mdm_package_catalogue_title_releases (
    title_id text PRIMARY KEY CHECK (length(title_id) BETWEEN 1 AND 64 AND title_id COLLATE "C" ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
    source_url text NOT NULL CHECK (length(source_url) BETWEEN 1 AND 2048),
    attempted_at timestamptz NOT NULL CHECK (isfinite(attempted_at)),
    status text NOT NULL CHECK (status IN ('pending', 'observed', 'failed')),
    checked_at timestamptz CHECK (checked_at IS NULL OR isfinite(checked_at)),
    reason text CHECK (reason IN ('source-unavailable')),
    latest_version text CHECK (latest_version IS NULL OR length(latest_version) BETWEEN 1 AND 255),
    latest_first_observed_at timestamptz CHECK (latest_first_observed_at IS NULL OR isfinite(latest_first_observed_at)),
    CHECK ((latest_version IS NULL) = (latest_first_observed_at IS NULL)),
    CHECK ((status = 'failed') = (reason IS NOT NULL)),
    CHECK (status = 'pending' OR checked_at IS NOT NULL),
    CHECK (status <> 'observed' OR latest_version IS NOT NULL)
);
REVOKE ALL ON mdm_package_catalogue_title_releases FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_package_catalogue_title_releases TO brewmdm_app;
GRANT UPDATE (source_url, attempted_at, status, checked_at, reason, latest_version, latest_first_observed_at) ON mdm_package_catalogue_title_releases TO brewmdm_app;

-- #1718: a replacement file for a hosted asset declaration is stored under the
-- revision that references it, so every issued revision keeps its exact bytes.
-- The file saved with the declaration stays in mdm_declaration_assets.
CREATE TABLE mdm_declaration_asset_revisions (
    revision_id uuid PRIMARY KEY,
    declaration_id uuid NOT NULL,
    content_type varchar(255) NOT NULL CHECK (content_type <> ''),
    content bytea NOT NULL CHECK (octet_length(content) > 0),
    content_length bigint NOT NULL CHECK (content_length = octet_length(content)),
    content_sha256 bytea NOT NULL CHECK (octet_length(content_sha256) = 32 AND content_sha256 = sha256(content)),
    -- A version marks a packed, authenticated credential envelope; the stored triple then covers ciphertext.
    content_key_version integer CHECK (content_key_version > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (revision_id, declaration_id) REFERENCES mdm_declaration_revisions (id, declaration_id) ON DELETE CASCADE
);

CREATE INDEX mdm_declaration_asset_revisions_declaration_idx ON mdm_declaration_asset_revisions (declaration_id);

REVOKE ALL ON mdm_declaration_asset_revisions FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_declaration_asset_revisions TO brewmdm_app;
GRANT SELECT ON mdm_declaration_asset_revisions TO brewmdm_mdm_assets;

-- #2939: custom attribute values from a script on each Mac. A script revision
-- is published inside the definition set publication and audited by that
-- publication's existing value-free event.
-- Immutable script revisions. A definition keeps one script_id for life; every
-- change, including removing the script, is the next revision. A revision with
-- no body retires the script. The timeout and output cap are the limits file's
-- values at publication, stored so the signed entry for a revision never moves.
CREATE TABLE custom_attribute_scripts (
    definition_id uuid NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    script_id uuid NOT NULL,
    set_id uuid NOT NULL REFERENCES custom_attribute_definition_sets (id),
    interpreter text CHECK (interpreter IN ('zsh', 'bash', 'python3')),
    body text CHECK (body <> ''),
    interval_seconds bigint CHECK (interval_seconds > 0),
    timeout_milliseconds bigint CHECK (timeout_milliseconds > 0),
    output_bytes_per_stream bigint CHECK (output_bytes_per_stream > 0),
    created_at timestamptz NOT NULL CHECK (isfinite(created_at)),
    PRIMARY KEY (definition_id, revision),
    UNIQUE (script_id, revision),
    CONSTRAINT custom_attribute_script_retired_check CHECK (
        (body IS NULL) = (interpreter IS NULL)
        AND (body IS NULL) = (interval_seconds IS NULL)
        AND (body IS NULL) = (timeout_milliseconds IS NULL)
        AND (body IS NULL) = (output_bytes_per_stream IS NULL)
    )
);

REVOKE ALL ON custom_attribute_scripts FROM PUBLIC;
GRANT SELECT, INSERT ON custom_attribute_scripts TO brewmdm_app;

-- A value is the agent's own report or a script's result. For a script, stale
-- marks a last run that failed, or a script revision newer than the value; the
-- last good value stays, and last_error names why the latest run gave none. A
-- definition's first failed run stores a JSON null value.
ALTER TABLE custom_attribute_values
    ADD COLUMN source text NOT NULL DEFAULT 'agent' CHECK (source IN ('agent', 'script')),
    ADD COLUMN stale boolean NOT NULL DEFAULT false,
    ADD COLUMN script_revision bigint CHECK (script_revision > 0),
    ADD COLUMN last_attempt_at timestamptz CHECK (last_attempt_at IS NULL OR isfinite(last_attempt_at)),
    ADD COLUMN last_error text CHECK (last_error IS NULL OR last_error IN (
        'exited-nonzero', 'signalled', 'timed-out', 'cancelled', 'output-unavailable', 'truncated',
        'unparseable', 'dropped-for-size', 'refused-not-authorised', 'refused-interpreter-unavailable', 'refused-containment-unavailable'
    )),
    ADD CONSTRAINT custom_attribute_value_source_check CHECK (
        source = 'script' OR (NOT stale AND script_revision IS NULL AND last_attempt_at IS NULL AND last_error IS NULL)
    ),
    ADD CONSTRAINT custom_attribute_value_error_check CHECK (last_error IS NULL OR stale);

GRANT UPDATE (source, stale, script_revision, last_attempt_at, last_error) ON custom_attribute_values TO brewmdm_app;

-- #3338 and #1718: an Apps and Books install keeps the declaration it published,
-- and a replaced hosted asset keeps its prior revisions (cascading with them), so
-- both stay out of the enforce-latest retirement scans.
CREATE OR REPLACE FUNCTION retire_mdm_update_latest_declarations(p_role text, p_limit integer)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
    candidate uuid;
    retired integer := 0;
BEGIN
    IF p_role IS NULL OR (p_role NOT IN ('laptop', 'server', 'ios') AND NOT public.mdm_update_latest_is_group(p_role)) OR p_limit IS NULL OR p_limit < 1 THEN
        RAISE EXCEPTION 'invalid enforce-latest declaration retirement request' USING ERRCODE = '22023';
    END IF;
    -- Nothing to retire takes no lock, so a prepare with nothing superseded
    -- never refuses a concurrent publication at its fence.
    IF NOT EXISTS (
        SELECT 1
        FROM public.mdm_declarations d
        WHERE starts_with(d.identifier, 'com.brewmdm.update-latest.' || p_role || '.')
          AND d.declaration_type = 'com.apple.configuration.softwareupdate.enforcement.specific'
          AND NOT EXISTS (SELECT 1 FROM public.mdm_update_latest_group_links l WHERE l.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_assignments a WHERE a.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_assets x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_cohort_desired_revisions r WHERE r.body->>'declarationId' = d.id::text)
          AND NOT EXISTS (
              SELECT 1 FROM public.mdm_layer_assignment_revisions lr
              JOIN public.mdm_declaration_revisions dr ON dr.id = lr.declaration_revision_id
              WHERE dr.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_agent_package_deliveries x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_assignments x WHERE x.profile_declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_deliveries x WHERE x.profile_declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_route_actions x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_command_ownership x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_protected_values x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (
              SELECT 1 FROM public.mdm_sealed_asset_revisions x
              JOIN public.mdm_declaration_revisions dr ON dr.id = x.revision_id AND dr.declaration_id = x.declaration_id
              WHERE dr.declaration_id = d.id)
          AND NOT EXISTS (
              SELECT 1 FROM public.mdm_beta_revision_bindings x
              JOIN public.mdm_declaration_revisions dr ON dr.id = x.revision_id AND dr.declaration_id = d.id
              WHERE dr.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_apps_books_installs x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_asset_revisions x WHERE x.declaration_id = d.id)
    ) THEN
        RETURN 0;
    END IF;
    LOCK TABLE public.mdm_declarations IN ROW EXCLUSIVE MODE;
    FOR candidate IN
        SELECT d.id
        FROM public.mdm_declarations d
        WHERE starts_with(d.identifier, 'com.brewmdm.update-latest.' || p_role || '.')
          AND d.declaration_type = 'com.apple.configuration.softwareupdate.enforcement.specific'
          AND NOT EXISTS (SELECT 1 FROM public.mdm_update_latest_group_links l WHERE l.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_assignments a WHERE a.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_assets x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_cohort_desired_revisions r WHERE r.body->>'declarationId' = d.id::text)
          AND NOT EXISTS (
              SELECT 1 FROM public.mdm_layer_assignment_revisions lr
              JOIN public.mdm_declaration_revisions dr ON dr.id = lr.declaration_revision_id
              WHERE dr.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_agent_package_deliveries x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_assignments x WHERE x.profile_declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_deliveries x WHERE x.profile_declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_route_actions x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_command_ownership x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_protected_values x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (
              SELECT 1 FROM public.mdm_sealed_asset_revisions x
              JOIN public.mdm_declaration_revisions dr ON dr.id = x.revision_id AND dr.declaration_id = x.declaration_id
              WHERE dr.declaration_id = d.id)
          AND NOT EXISTS (
              SELECT 1 FROM public.mdm_beta_revision_bindings x
              JOIN public.mdm_declaration_revisions dr ON dr.id = x.revision_id AND dr.declaration_id = x.declaration_id
              WHERE dr.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_apps_books_installs x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_asset_revisions x WHERE x.declaration_id = d.id)
        ORDER BY d.created_at, d.id
        LIMIT p_limit
        FOR UPDATE OF d SKIP LOCKED
    LOOP
        BEGIN
            PERFORM set_config('brewmdm.retiring_declaration', candidate::text, true);
            DELETE FROM public.mdm_declarations WHERE id = candidate;
            retired := retired + 1;
        EXCEPTION WHEN foreign_key_violation OR restrict_violation THEN
            NULL;
        END;
    END LOOP;
    PERFORM set_config('brewmdm.retiring_declaration', '', true);
    RETURN retired;
END;
$$;

-- #340, migration only: a key already revealed before this step starts its
-- rotate-after-reveal timer at the status row's last change, which is never
-- earlier than its reveal.
UPDATE mdm_filevault_status SET first_revealed_at = updated_at WHERE revealed_since_rotation;
