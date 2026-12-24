-- brewmdm-migration: 306
-- from-digest: 551e08c287e3974103d27aa995fc4d916993f7922d00ee8c93e5ddf1558483ef
-- to-digest: a4eb2576f63aee864bcabeb5664df8e1deece314b24696a97b82d9e1421cc654
-- #1670: retire the storage of local human sign-in. Passkeys, invitations, emailed
-- links, recovery and the development sign-in are gone from the server, and people
-- sign in with the identity provider only. Users, sessions, email identities, API
-- tokens, audit events, device state, report recipients, email quota counters and
-- maintenance run history stay. No CASCADE: an unlisted dependency stops this.

-- This step deletes no row. Hold every table against new rows, then
-- refuse if one still has a row. The whole step rolls back with the refusal.
LOCK TABLE
    public.mdm_filevault_reveal_challenge_bindings,
    public.mdm_activation_lock_reveal_challenges,
    public.email_magic_link_deliveries,
    public.email_magic_link_tokens,
    public.authenticator_loss_recovery_deliveries,
    public.authenticator_loss_recovery_tokens,
    public.owner_recovery_addresses,
    public.webauthn_challenges,
    public.maintenance_invitation_admission_receipts,
    public.maintenance_invitation_admission_cursors,
    public.invitation_email_deliveries,
    public.invitation_acceptance_receipts,
    public.invitation_creation_receipts,
    public.invitation_admission_buckets,
    public.invitations,
    public.auth_flow_events,
    public.auth_flow_charges,
    public.auth_flow_attempts,
    public.recovery_codes,
    public.recovery_code_sets,
    public.credential_revocation_receipts,
    public.instance_bootstrap,
    public.user_credentials,
    public.nonproduction_oidc_seed
    IN ACCESS EXCLUSIVE MODE;
DO $$
DECLARE
    retired text;
    occupied boolean;
    held text[] := '{}';
BEGIN
    FOREACH retired IN ARRAY ARRAY[
        'mdm_filevault_reveal_challenge_bindings',
        'mdm_activation_lock_reveal_challenges',
        'email_magic_link_deliveries',
        'email_magic_link_tokens',
        'authenticator_loss_recovery_deliveries',
        'authenticator_loss_recovery_tokens',
        'owner_recovery_addresses',
        'webauthn_challenges',
        'maintenance_invitation_admission_receipts',
        'maintenance_invitation_admission_cursors',
        'invitation_email_deliveries',
        'invitation_acceptance_receipts',
        'invitation_creation_receipts',
        'invitation_admission_buckets',
        'invitations',
        'auth_flow_events',
        'auth_flow_charges',
        'auth_flow_attempts',
        'recovery_codes',
        'recovery_code_sets',
        'credential_revocation_receipts',
        'instance_bootstrap',
        'user_credentials',
        'nonproduction_oidc_seed'
    ] LOOP
        EXECUTE format('SELECT EXISTS (SELECT 1 FROM public.%I)', retired) INTO occupied;
        IF occupied THEN
            held := held || retired;
        END IF;
    END LOOP;
    IF cardinality(held) > 0 THEN
        RAISE EXCEPTION 'retired sign-in tables still hold rows, so nothing was changed: %', array_to_string(held, ', ')
            USING HINT = 'Export and review those rows, or restore the matching release. This step deletes no data.';
    END IF;
END;
$$;

-- The cohort fence stops locking the FileVault challenge table. Its registry row
-- stays as history: recorded movements name it, and an older preview still counts
-- them.
CREATE OR REPLACE FUNCTION public.lock_mdm_cohort_sources() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
 LOCK TABLE public.advisory_findings,public.advisory_package_assessments,public.advisory_refreshes,public.custom_attribute_admin_values,public.custom_attribute_definition_sets,public.custom_attribute_reports,public.custom_attribute_scripts,public.custom_attribute_values,public.device_custodian_assignments,public.device_details,public.device_fact_heads,public.device_fact_observations,public.device_group_memberships,public.device_group_revisions,public.device_group_rules,public.device_groups,public.device_homebrew_compliance_state,public.device_homebrew_inventory_current_packages,public.device_homebrew_inventory_heads,public.device_operator_note_entries,public.device_operator_note_revisions,public.endpoint_liveness_runtime_policy,public.external_device_metadata_correlations,public.external_device_metadata_provider_configurations,public.external_device_metadata_records,public.external_device_metadata_snapshots,public.external_device_metadata_sync_runs,public.managed_endpoints,public.mdm_ade_assignment_completions,public.mdm_ade_assignment_intents,public.mdm_ade_bridge_admissions,public.mdm_ade_bridge_assignment_receipts,public.mdm_ade_bridge_authentications,public.mdm_ade_bridge_events,public.mdm_ade_bridge_observations,public.mdm_ade_bridge_readbacks,public.mdm_ade_bridge_renewals,public.mdm_ade_device_operations,public.mdm_ade_devices,public.mdm_ade_enrolment_bridges,public.mdm_ade_onboarding_attempts,public.mdm_ade_onboarding_candidates,public.mdm_ade_onboarding_head,public.mdm_ade_onboarding_key_custody,public.mdm_ade_onboarding_records,public.mdm_ade_profile_assignments,public.mdm_ade_profile_provenance,public.mdm_ade_profiles,public.mdm_ade_sync_attempts,public.mdm_ade_sync_receipts,public.mdm_ade_sync_state,public.mdm_ade_token_custody,public.mdm_agent_device_correlations,public.mdm_agent_package_deliveries,public.mdm_app_management_ownership,public.mdm_apps_books_assignments,public.mdm_apps_books_custody_events,public.mdm_apps_books_custody_heads,public.mdm_apps_books_custody_records,public.mdm_apps_books_job_assignments,public.mdm_apps_books_jobs,public.mdm_apps_books_notifications,public.mdm_apps_books_units,public.mdm_apps_books_webhook_auth_receipts,public.mdm_apps_books_webhook_eligibility,public.mdm_apps_books_webhook_endpoints,public.mdm_bootstrap_token_alarms,public.mdm_bootstrap_token_watches,public.mdm_certificate_auth_associations,public.mdm_cohort_desired_heads,public.mdm_cohort_desired_revisions,public.mdm_cohort_native_receipts,public.mdm_cohort_outbox,public.mdm_cohort_profile_roles,public.mdm_cohort_target_heads,public.mdm_command_queue_alarms,public.mdm_command_result_history,public.mdm_command_results,public.mdm_commands,public.mdm_correlation_resolutions,public.mdm_declaration_assets,public.mdm_declaration_assignments,public.mdm_declaration_operator_receipts,public.mdm_declaration_revisions,public.mdm_declaration_status_facts,public.mdm_declaration_status_ingest,public.mdm_declaration_status_reports,public.mdm_declarations,public.mdm_device_channel_reinstatements,public.mdm_device_escrow,public.mdm_device_locations,public.mdm_device_os_observations,public.mdm_devices,public.mdm_enrolment_declaration_manifests,public.mdm_enrolment_declarative_state,public.mdm_enrolment_device_facts,public.mdm_enrolment_queue,public.mdm_enrolment_retirement_receipts,public.mdm_enrolments,public.mdm_enterprise_application_deliveries,public.mdm_filevault_escrow_keys,public.mdm_filevault_prk_escrow,public.mdm_filevault_rotations,public.mdm_filevault_status,public.mdm_instance_credentials,public.mdm_inventory_facts,public.mdm_issued_access_rights,public.mdm_issued_access_rights_archive,public.mdm_issued_profile_identities,public.mdm_issued_profile_rights,public.mdm_layer_assignment_revisions,public.mdm_layer_assignments,public.mdm_layer_conflicts,public.mdm_layer_control,public.mdm_layer_control_receipts,public.mdm_layer_device_state,public.mdm_layer_enrolment_citations,public.mdm_layer_evaluations,public.mdm_layer_generation_entries,public.mdm_layer_group_priorities,public.mdm_layer_group_priority_revisions,public.mdm_layer_triggers,public.mdm_layer_units,public.mdm_migration_wave_devices,public.mdm_profile_assignments,public.mdm_profile_command_ownership,public.mdm_profile_deliveries,public.mdm_profile_delivery_receipts,public.mdm_profile_document_payload_owners,public.mdm_profile_document_payloads,public.mdm_profile_document_profile_owners,public.mdm_profile_document_revisions,public.mdm_profile_documents,public.mdm_profile_intent_receipts,public.mdm_profile_issuance_receipts,public.mdm_profile_manifest_witnesses,public.mdm_profile_removal_receipts,public.mdm_profile_route_actions,public.mdm_profile_route_audit,public.mdm_profiles,public.mdm_push_custody,public.mdm_push_dispatch,public.mdm_push_onboarding_sessions,public.mdm_remote_operation_receipts,public.mdm_retired_device_channels,public.mdm_retired_profile_lineages,public.mdm_retirement_enrolments,public.mdm_retirement_identities,public.mdm_return_to_service_plans,public.mdm_return_to_service_wifi,public.mdm_rts_successor_handoffs,public.mdm_scep_challenges,public.mdm_scep_identities,public.mdm_sealed_command_bodies,public.mdm_software_update_catalogue_snapshots,public.mdm_software_update_catalogue_state,public.mdm_update_latest_group_links,public.mdm_update_latest_group_resolutions,public.mdm_update_latest_intents,public.mdm_users,public.policy_device_heads,public.posture_rule_result_states,public.posture_verdict_states IN SHARE MODE NOWAIT;
END;
$$;
REVOKE ALL ON FUNCTION public.lock_mdm_cohort_sources() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.lock_mdm_cohort_sources() TO brewmdm_app;

-- Reveal challenges. Their indexes, grants and triggers go with them.
DROP TABLE public.mdm_filevault_reveal_challenge_bindings;
DROP TABLE public.mdm_activation_lock_reveal_challenges;

-- Emailed sign-in links and authenticator-loss recovery.
DROP TABLE public.email_magic_link_deliveries;
DROP TABLE public.email_magic_link_tokens;
DROP TABLE public.authenticator_loss_recovery_deliveries;
DROP TABLE public.authenticator_loss_recovery_tokens;
DROP TABLE public.owner_recovery_addresses;

-- Passkey challenges. The reveal bindings above and the link to an invitation
-- were the only foreign keys on them.
DROP TABLE public.webauthn_challenges;

-- Invitations.
DROP TABLE public.maintenance_invitation_admission_receipts;
DROP TABLE public.maintenance_invitation_admission_cursors;
DROP TABLE public.invitation_email_deliveries;
DROP TABLE public.invitation_acceptance_receipts;
DROP TABLE public.invitation_creation_receipts;
DROP TABLE public.invitation_admission_buckets;
DROP TABLE public.invitations;
DROP FUNCTION public.revoke_prior_invitations_on_reissue();
DROP FUNCTION public.enforce_invitation_creator_role_ceiling();

-- Sign-in attempt receipts.
DROP TABLE public.auth_flow_events;
DROP TABLE public.auth_flow_charges;
DROP TABLE public.auth_flow_attempts;
DROP FUNCTION public.auth_flow_guard_attempt();
DROP FUNCTION public.auth_flow_reject_mutation();
DROP FUNCTION public.auth_flow_check_graph();

-- Recovery codes, credential revocation receipts and the bootstrap token.
DROP TABLE public.recovery_codes;
DROP TABLE public.recovery_code_sets;
DROP TABLE public.credential_revocation_receipts;
DROP TABLE public.instance_bootstrap;

-- Local credentials. With none stored, the foreign key means that no session
-- names one. Dropping the column also drops that key and the two CHECKs that
-- name it, so the rule that a recovery session names no identity is added again.
ALTER TABLE public.sessions DROP COLUMN fresh_credential_id;
ALTER TABLE public.sessions ADD CONSTRAINT sessions_recovery_names_no_identity
    CHECK (scope = 'general' OR oidc_identity_id IS NULL);
DROP TABLE public.user_credentials;

-- The marker of the retired non-production seed.
DROP TABLE public.nonproduction_oidc_seed;
