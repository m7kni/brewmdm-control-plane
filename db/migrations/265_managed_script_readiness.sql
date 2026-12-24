-- brewmdm-migration: 265
-- from-digest: 50bb6e17362ff3245fa4d38505a60c6035db4c03e818b567111e26303ba5cd44
-- to-digest: b64d56130c094a4554682f1eb6de5eac140698020d403902df168fef810ef901
-- Absence means unknown, never permission to initialise script history.
-- Only a new agent claim creates a pending row. No legacy backfill.
CREATE TABLE public.managed_script_readiness (
    device_id uuid PRIMARY KEY REFERENCES public.managed_endpoints (id) ON DELETE CASCADE,
    instance_id uuid NOT NULL REFERENCES public.brewmdm_instance_identity (instance_id),
    first_acknowledged_at timestamptz,
    publication_id uuid CHECK (publication_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    refused_at timestamptz,
    reason text,
    -- One outstanding inspection, bound to the session, identity, origin
    -- and binding generation. Never store the wire identifier itself.
    inspection_digest bytea CHECK (octet_length(inspection_digest) = 32),
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((first_acknowledged_at IS NULL) = (publication_id IS NULL)),
    CHECK (CASE WHEN refused_at IS NULL THEN reason IS NULL OR reason = 'storage-unavailable'
                ELSE reason IS NOT NULL AND reason IN ('history-missing', 'history-invalid') END)
);

-- Keep the first acknowledgement and any definitive refusal across key and
-- session replacements. Only endpoint erasure removes the history with it.
CREATE FUNCTION public.guard_managed_script_readiness() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.first_acknowledged_at IS NOT NULL OR NEW.refused_at IS NOT NULL OR NEW.reason IS NOT NULL
           OR NEW.inspection_digest IS NOT NULL
           OR NOT EXISTS (SELECT 1 FROM public.device_enrollment_claims
                          WHERE reserved_device_id = NEW.device_id AND status = 'approved') THEN
            RAISE EXCEPTION 'script readiness requires a new approved claim' USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.device_id IS DISTINCT FROM OLD.device_id OR NEW.instance_id IS DISTINCT FROM OLD.instance_id
          OR (OLD.first_acknowledged_at IS NOT NULL AND NEW.first_acknowledged_at IS DISTINCT FROM OLD.first_acknowledged_at)
          OR (OLD.publication_id IS NOT NULL AND NEW.publication_id IS DISTINCT FROM OLD.publication_id)
          OR OLD.refused_at IS NOT NULL THEN
        RAISE EXCEPTION 'script readiness cannot be reset' USING ERRCODE = 'check_violation';
    ELSIF NEW.inspection_digest IS NOT NULL THEN
        -- Issuing a fence cannot itself change the readiness disposition.
        IF NEW.inspection_digest IS NOT DISTINCT FROM OLD.inspection_digest
           OR NEW.first_acknowledged_at IS DISTINCT FROM OLD.first_acknowledged_at
           OR NEW.reason IS DISTINCT FROM OLD.reason OR NEW.refused_at IS NOT NULL
           OR NEW.changed_at IS DISTINCT FROM OLD.changed_at THEN
            RAISE EXCEPTION 'invalid script readiness inspection' USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.first_acknowledged_at IS DISTINCT FROM OLD.first_acknowledged_at
          OR (OLD.reason IS NOT NULL AND NEW.reason IS NULL) THEN
        -- Initial acknowledgement and clearing a temporary hold must both
        -- consume an outstanding inspection, never a prior refusal.
        IF OLD.inspection_digest IS NULL OR NEW.first_acknowledged_at IS NULL OR NEW.reason IS NOT NULL THEN
            RAISE EXCEPTION 'script readiness requires inspection' USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public.guard_managed_script_readiness() FROM PUBLIC;
CREATE TRIGGER managed_script_readiness_guard BEFORE INSERT OR UPDATE ON public.managed_script_readiness
    FOR EACH ROW EXECUTE FUNCTION public.guard_managed_script_readiness();

REVOKE ALL ON public.managed_script_readiness FROM PUBLIC;
GRANT SELECT, INSERT (device_id, instance_id),
      UPDATE (inspection_digest, first_acknowledged_at, publication_id, refused_at, reason, changed_at)
    ON public.managed_script_readiness TO brewmdm_app;

-- Scripted attribute cohort source.
INSERT INTO public.mdm_cohort_source_registry (source_name, key_columns)
VALUES ('custom_attribute_scripts', ARRAY['definition_id', 'revision']);

CREATE TRIGGER mdm_cohort_source_movement
    AFTER INSERT OR UPDATE OR DELETE ON public.custom_attribute_scripts
    FOR EACH ROW EXECUTE FUNCTION public.record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate
    BEFORE TRUNCATE ON public.custom_attribute_scripts
    FOR EACH STATEMENT EXECUTE FUNCTION public.refuse_mdm_cohort_receipt_mutation();

CREATE OR REPLACE FUNCTION public.lock_mdm_cohort_sources() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
 LOCK TABLE public.advisory_findings,public.advisory_package_assessments,public.advisory_refreshes,public.custom_attribute_admin_values,public.custom_attribute_definition_sets,public.custom_attribute_reports,public.custom_attribute_scripts,public.custom_attribute_values,public.device_custodian_assignments,public.device_details,public.device_fact_heads,public.device_fact_observations,public.device_group_memberships,public.device_group_revisions,public.device_group_rules,public.device_groups,public.device_homebrew_compliance_state,public.device_homebrew_inventory_current_packages,public.device_homebrew_inventory_heads,public.device_operator_note_entries,public.device_operator_note_revisions,public.endpoint_liveness_runtime_policy,public.external_device_metadata_correlations,public.external_device_metadata_provider_configurations,public.external_device_metadata_records,public.external_device_metadata_snapshots,public.external_device_metadata_sync_runs,public.managed_endpoints,public.mdm_ade_assignment_completions,public.mdm_ade_assignment_intents,public.mdm_ade_bridge_admissions,public.mdm_ade_bridge_assignment_receipts,public.mdm_ade_bridge_authentications,public.mdm_ade_bridge_events,public.mdm_ade_bridge_observations,public.mdm_ade_bridge_readbacks,public.mdm_ade_bridge_renewals,public.mdm_ade_device_operations,public.mdm_ade_devices,public.mdm_ade_enrolment_bridges,public.mdm_ade_onboarding_attempts,public.mdm_ade_onboarding_candidates,public.mdm_ade_onboarding_head,public.mdm_ade_onboarding_key_custody,public.mdm_ade_onboarding_records,public.mdm_ade_profile_assignments,public.mdm_ade_profile_provenance,public.mdm_ade_profiles,public.mdm_ade_sync_attempts,public.mdm_ade_sync_receipts,public.mdm_ade_sync_state,public.mdm_ade_token_custody,public.mdm_agent_device_correlations,public.mdm_agent_package_deliveries,public.mdm_app_management_ownership,public.mdm_apps_books_assignments,public.mdm_apps_books_custody_events,public.mdm_apps_books_custody_heads,public.mdm_apps_books_custody_records,public.mdm_apps_books_job_assignments,public.mdm_apps_books_jobs,public.mdm_apps_books_notifications,public.mdm_apps_books_units,public.mdm_apps_books_webhook_auth_receipts,public.mdm_apps_books_webhook_eligibility,public.mdm_apps_books_webhook_endpoints,public.mdm_bootstrap_token_alarms,public.mdm_bootstrap_token_watches,public.mdm_certificate_auth_associations,public.mdm_cohort_desired_heads,public.mdm_cohort_desired_revisions,public.mdm_cohort_native_receipts,public.mdm_cohort_outbox,public.mdm_cohort_profile_roles,public.mdm_cohort_target_heads,public.mdm_command_queue_alarms,public.mdm_command_result_history,public.mdm_command_results,public.mdm_commands,public.mdm_correlation_resolutions,public.mdm_declaration_assets,public.mdm_declaration_assignments,public.mdm_declaration_operator_receipts,public.mdm_declaration_revisions,public.mdm_declaration_status_facts,public.mdm_declaration_status_ingest,public.mdm_declaration_status_reports,public.mdm_declarations,public.mdm_device_channel_reinstatements,public.mdm_device_escrow,public.mdm_device_locations,public.mdm_device_os_observations,public.mdm_devices,public.mdm_enrolment_declaration_manifests,public.mdm_enrolment_declarative_state,public.mdm_enrolment_device_facts,public.mdm_enrolment_queue,public.mdm_enrolment_retirement_receipts,public.mdm_enrolments,public.mdm_enterprise_application_deliveries,public.mdm_filevault_escrow_keys,public.mdm_filevault_prk_escrow,public.mdm_filevault_reveal_challenge_bindings,public.mdm_filevault_rotations,public.mdm_filevault_status,public.mdm_instance_credentials,public.mdm_inventory_facts,public.mdm_issued_access_rights,public.mdm_issued_access_rights_archive,public.mdm_issued_profile_identities,public.mdm_issued_profile_rights,public.mdm_layer_assignment_revisions,public.mdm_layer_assignments,public.mdm_layer_conflicts,public.mdm_layer_control,public.mdm_layer_control_receipts,public.mdm_layer_device_state,public.mdm_layer_enrolment_citations,public.mdm_layer_evaluations,public.mdm_layer_generation_entries,public.mdm_layer_group_priorities,public.mdm_layer_group_priority_revisions,public.mdm_layer_triggers,public.mdm_layer_units,public.mdm_profile_assignments,public.mdm_profile_command_ownership,public.mdm_profile_deliveries,public.mdm_profile_delivery_receipts,public.mdm_profile_document_payload_owners,public.mdm_profile_document_payloads,public.mdm_profile_document_profile_owners,public.mdm_profile_document_revisions,public.mdm_profile_documents,public.mdm_profile_intent_receipts,public.mdm_profile_issuance_receipts,public.mdm_profile_manifest_witnesses,public.mdm_profile_removal_receipts,public.mdm_profile_route_actions,public.mdm_profile_route_audit,public.mdm_profiles,public.mdm_push_custody,public.mdm_push_dispatch,public.mdm_push_onboarding_sessions,public.mdm_remote_operation_receipts,public.mdm_retired_device_channels,public.mdm_retired_profile_lineages,public.mdm_retirement_enrolments,public.mdm_retirement_identities,public.mdm_return_to_service_plans,public.mdm_return_to_service_wifi,public.mdm_rts_successor_handoffs,public.mdm_scep_challenges,public.mdm_scep_identities,public.mdm_sealed_command_bodies,public.mdm_software_update_catalogue_snapshots,public.mdm_software_update_catalogue_state,public.mdm_update_latest_group_links,public.mdm_update_latest_group_resolutions,public.mdm_update_latest_intents,public.mdm_users,public.policy_device_heads,public.posture_rule_result_states,public.posture_verdict_states IN SHARE MODE NOWAIT;
END;
$$;
REVOKE ALL ON FUNCTION public.lock_mdm_cohort_sources() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.lock_mdm_cohort_sources() TO brewmdm_app;
