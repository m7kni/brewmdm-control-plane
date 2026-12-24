package cohort

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// sourceTables is the fixed migration-installed registry approved by the
// independent source-reader review. Do not derive it from user input or SQL
// catalogue discovery at runtime. The complete set includes universe changes.
// It is also the exact lock list of lock_mdm_cohort_sources.
var sourceTables = []string{
	"public.advisory_findings",
	"public.advisory_package_assessments",
	"public.advisory_refreshes",
	"public.custom_attribute_admin_values",
	"public.custom_attribute_definition_sets",
	"public.custom_attribute_reports",
	"public.custom_attribute_scripts",
	"public.custom_attribute_values",
	"public.device_custodian_assignments",
	"public.device_details",
	"public.device_fact_heads",
	"public.device_fact_observations",
	"public.device_group_membership_spans",
	"public.device_group_revisions",
	"public.device_group_rules",
	"public.device_groups",
	"public.device_homebrew_compliance_state",
	"public.device_homebrew_inventory_current_packages",
	"public.device_homebrew_inventory_heads",
	"public.device_operator_note_entries",
	"public.device_operator_note_revisions",
	"public.endpoint_liveness_runtime_policy",
	"public.external_device_metadata_correlations",
	"public.external_device_metadata_provider_configurations",
	"public.external_device_metadata_records",
	"public.external_device_metadata_snapshots",
	"public.external_device_metadata_sync_runs",
	"public.managed_endpoints",
	"public.mdm_ade_assignment_completions",
	"public.mdm_ade_assignment_intents",
	"public.mdm_ade_bridge_admissions",
	"public.mdm_ade_bridge_assignment_receipts",
	"public.mdm_ade_bridge_authentications",
	"public.mdm_ade_bridge_events",
	"public.mdm_ade_bridge_observations",
	"public.mdm_ade_bridge_readbacks",
	"public.mdm_ade_bridge_renewals",
	"public.mdm_ade_device_operations",
	"public.mdm_ade_devices",
	"public.mdm_ade_enrolment_bridges",
	"public.mdm_ade_onboarding_attempts",
	"public.mdm_ade_onboarding_candidates",
	"public.mdm_ade_onboarding_head",
	"public.mdm_ade_onboarding_key_custody",
	"public.mdm_ade_onboarding_records",
	"public.mdm_ade_profile_assignments",
	"public.mdm_ade_profile_provenance",
	"public.mdm_ade_profiles",
	"public.mdm_ade_sync_attempts",
	"public.mdm_ade_sync_receipts",
	"public.mdm_ade_sync_state",
	"public.mdm_ade_token_custody",
	"public.mdm_agent_device_correlations",
	"public.mdm_agent_package_deliveries",
	"public.mdm_app_management_ownership",
	"public.mdm_apps_books_assignments",
	"public.mdm_apps_books_custody_events",
	"public.mdm_apps_books_custody_heads",
	"public.mdm_apps_books_custody_records",
	"public.mdm_apps_books_job_assignments",
	"public.mdm_apps_books_jobs",
	"public.mdm_apps_books_notifications",
	"public.mdm_apps_books_units",
	"public.mdm_apps_books_webhook_auth_receipts",
	"public.mdm_apps_books_webhook_eligibility",
	"public.mdm_apps_books_webhook_endpoints",
	"public.mdm_bootstrap_token_alarms",
	"public.mdm_bootstrap_token_watches",
	"public.mdm_certificate_auth_associations",
	"public.mdm_cohort_desired_heads",
	"public.mdm_cohort_desired_revisions",
	"public.mdm_cohort_native_receipts",
	"public.mdm_cohort_outbox",
	"public.mdm_cohort_profile_roles",
	"public.mdm_cohort_target_heads",
	"public.mdm_command_queue_alarms",
	"public.mdm_command_result_history",
	"public.mdm_command_results",
	"public.mdm_commands",
	"public.mdm_correlation_resolutions",
	"public.mdm_declaration_assets",
	"public.mdm_declaration_assignments",
	"public.mdm_declaration_operator_receipts",
	"public.mdm_declaration_revisions",
	"public.mdm_declaration_status_facts",
	"public.mdm_declaration_status_ingest",
	"public.mdm_declaration_status_reports",
	"public.mdm_declarations",
	"public.mdm_device_channel_reinstatements",
	"public.mdm_device_escrow",
	"public.mdm_device_locations",
	"public.mdm_device_os_observations",
	"public.mdm_devices",
	"public.mdm_enrolment_declaration_manifests",
	"public.mdm_enrolment_declarative_state",
	"public.mdm_enrolment_device_facts",
	"public.mdm_enrolment_queue",
	"public.mdm_enrolment_retirement_receipts",
	"public.mdm_enrolments",
	"public.mdm_enterprise_application_deliveries",
	"public.mdm_filevault_escrow_keys",
	"public.mdm_filevault_prk_escrow",
	"public.mdm_filevault_rotations",
	"public.mdm_filevault_status",
	"public.mdm_instance_credentials",
	"public.mdm_inventory_facts",
	"public.mdm_issued_access_rights",
	"public.mdm_issued_access_rights_archive",
	"public.mdm_issued_profile_identities",
	"public.mdm_issued_profile_rights",
	"public.mdm_layer_assignment_revisions",
	"public.mdm_layer_assignments",
	"public.mdm_layer_conflicts",
	"public.mdm_layer_control",
	"public.mdm_layer_control_receipts",
	"public.mdm_layer_device_state",
	"public.mdm_layer_enrolment_citations",
	"public.mdm_layer_evaluations",
	"public.mdm_layer_generation_entries",
	"public.mdm_layer_group_priorities",
	"public.mdm_layer_group_priority_revisions",
	"public.mdm_layer_triggers",
	"public.mdm_layer_units",
	"public.mdm_migration_wave_devices",
	"public.mdm_profile_assignments",
	"public.mdm_profile_command_ownership",
	"public.mdm_profile_deliveries",
	"public.mdm_profile_delivery_receipts",
	"public.mdm_profile_document_payload_owners",
	"public.mdm_profile_document_payloads",
	"public.mdm_profile_document_profile_owners",
	"public.mdm_profile_document_revisions",
	"public.mdm_profile_documents",
	"public.mdm_profile_intent_receipts",
	"public.mdm_profile_issuance_receipts",
	"public.mdm_profile_manifest_witnesses",
	"public.mdm_profile_removal_receipts",
	"public.mdm_profile_route_actions",
	"public.mdm_profile_route_audit",
	"public.mdm_profiles",
	"public.mdm_push_custody",
	"public.mdm_push_dispatch",
	"public.mdm_push_onboarding_sessions",
	"public.mdm_remote_operation_receipts",
	"public.mdm_retired_device_channels",
	"public.mdm_retired_profile_lineages",
	"public.mdm_retirement_enrolments",
	"public.mdm_retirement_identities",
	"public.mdm_return_to_service_plans",
	"public.mdm_return_to_service_wifi",
	"public.mdm_rts_successor_handoffs",
	"public.mdm_scep_challenges",
	"public.mdm_scep_identities",
	"public.mdm_sealed_command_bodies",
	"public.mdm_software_update_catalogue_snapshots",
	"public.mdm_software_update_catalogue_state",
	"public.mdm_update_latest_group_links",
	"public.mdm_update_latest_group_resolutions",
	"public.mdm_update_latest_intents",
	"public.mdm_users",
	"public.policy_device_heads",
	"public.posture_rule_result_states",
	"public.posture_verdict_states",
}

// historySource is registered but has no table. The FileVault challenge table
// went with local sign-in (#1670). Its registry row stays because recorded
// movements name it, and a preview from before them must still be refused.
const historySource = "public.mdm_filevault_reveal_challenge_bindings"

func verifySourceRegistry(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `SELECT 'public.'||source_name FROM mdm_cohort_source_registry ORDER BY source_name COLLATE "C"`)
	if err != nil {
		return err
	}
	defer rows.Close()
	index, history := 0, 0
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			return err
		}
		if name == historySource {
			history++
			continue
		}
		if index >= len(sourceTables) || name != sourceTables[index] {
			return ErrUnavailable
		}
		index++
	}
	if rows.Err() != nil {
		return rows.Err()
	}
	if index != len(sourceTables) || history != 1 {
		return ErrUnavailable
	}
	return nil
}
