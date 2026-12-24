-- brewmdm-migration: 171
-- from-digest: 81388f83f1356569fed7741786c479101724418abfab4e39aca83d995d18cfbc
-- to-digest: c06d7962e9e93e9e0e2aa7902e159e87d900620b411fe87765cb9406d8264808

-- Group rule fact provenance and cohort fences (#1570 review repair).
--
-- A posture verdict now records when it was last evaluated and the
-- authentication generation of the enrolment it was evaluated for. The sweep
-- renews both on every pass, so a group rule can tell a current verdict from
-- one a failing sweep left behind, and from one an earlier enrolment of the
-- same channel earned. A row no sweep has renewed yet carries neither, and the
-- verdict is unknown to a rule until the next sweep.
ALTER TABLE posture_verdict_states
    ADD COLUMN evaluated_at timestamptz CHECK (isfinite(evaluated_at)),
    ADD COLUMN authentication_generation uuid;
GRANT UPDATE (evaluated_at, authentication_generation) ON posture_verdict_states TO brewmdm_app;

-- Every table a group rule reads a fact from is a cohort source: any movement
-- after a cohort preview's snapshot refuses its publication, and the
-- publication fence locks it. Renewing evaluated_at alone moves nothing a rule
-- decides (it can only keep a verdict current for longer), and the sweep does
-- it for every device on every pass, so like last_seen_at (migration 129) it
-- is not a movement.
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'advisory_findings',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.advisory_findings'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON advisory_findings FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON advisory_findings FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'advisory_package_assessments',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.advisory_package_assessments'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON advisory_package_assessments FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON advisory_package_assessments FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'advisory_refreshes',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.advisory_refreshes'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON advisory_refreshes FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON advisory_refreshes FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'custom_attribute_definition_sets',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.custom_attribute_definition_sets'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON custom_attribute_definition_sets FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON custom_attribute_definition_sets FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'custom_attribute_reports',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.custom_attribute_reports'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON custom_attribute_reports FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON custom_attribute_reports FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'custom_attribute_values',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.custom_attribute_values'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON custom_attribute_values FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON custom_attribute_values FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'posture_rule_result_states',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.posture_rule_result_states'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR UPDATE OR DELETE ON posture_rule_result_states FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON posture_rule_result_states FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();
INSERT INTO mdm_cohort_source_registry(source_name,key_columns)
 SELECT 'posture_verdict_states',array_agg(attribute.attname::text ORDER BY item.ordinality)
 FROM pg_index index_record CROSS JOIN LATERAL unnest(index_record.indkey) WITH ORDINALITY item(attnum,ordinality)
 JOIN pg_attribute attribute ON attribute.attrelid=index_record.indrelid AND attribute.attnum=item.attnum
 WHERE index_record.indrelid='public.posture_verdict_states'::regclass AND index_record.indisprimary;
CREATE TRIGGER mdm_cohort_source_movement AFTER INSERT OR DELETE ON posture_verdict_states FOR EACH ROW EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_movement_update AFTER UPDATE ON posture_verdict_states FOR EACH ROW WHEN ((to_jsonb(OLD) - 'evaluated_at'::text) IS DISTINCT FROM (to_jsonb(NEW) - 'evaluated_at'::text)) EXECUTE FUNCTION record_mdm_cohort_source_movement();
CREATE TRIGGER mdm_cohort_source_no_truncate BEFORE TRUNCATE ON posture_verdict_states FOR EACH STATEMENT EXECUTE FUNCTION refuse_mdm_cohort_receipt_mutation();

-- The publication fence locks every registered source, the eight above included.
CREATE OR REPLACE FUNCTION lock_mdm_cohort_sources() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 LOCK TABLE public.advisory_findings,public.advisory_package_assessments,public.advisory_refreshes,public.custom_attribute_definition_sets,public.custom_attribute_reports,public.custom_attribute_values,public.device_custodian_assignments,public.device_fact_heads,public.device_fact_observations,public.device_group_memberships,public.device_group_revisions,public.device_group_rules,public.device_groups,public.device_homebrew_compliance_state,public.device_homebrew_inventory_current_packages,public.device_homebrew_inventory_heads,public.endpoint_liveness_runtime_policy,public.external_device_metadata_correlations,public.external_device_metadata_provider_configurations,public.external_device_metadata_records,public.external_device_metadata_snapshots,public.external_device_metadata_sync_runs,public.managed_endpoints,public.mdm_ade_assignment_completions,public.mdm_ade_assignment_intents,public.mdm_ade_bridge_admissions,public.mdm_ade_bridge_assignment_receipts,public.mdm_ade_bridge_authentications,public.mdm_ade_bridge_events,public.mdm_ade_bridge_observations,public.mdm_ade_bridge_readbacks,public.mdm_ade_bridge_renewals,public.mdm_ade_device_operations,public.mdm_ade_devices,public.mdm_ade_enrolment_bridges,public.mdm_ade_onboarding_attempts,public.mdm_ade_onboarding_candidates,public.mdm_ade_onboarding_head,public.mdm_ade_onboarding_key_custody,public.mdm_ade_onboarding_records,public.mdm_ade_profile_assignments,public.mdm_ade_profile_provenance,public.mdm_ade_profiles,public.mdm_ade_sync_attempts,public.mdm_ade_sync_receipts,public.mdm_ade_sync_state,public.mdm_ade_token_custody,public.mdm_agent_device_correlations,public.mdm_agent_package_deliveries,public.mdm_app_management_ownership,public.mdm_apps_books_assignments,public.mdm_apps_books_custody_events,public.mdm_apps_books_custody_heads,public.mdm_apps_books_custody_records,public.mdm_apps_books_job_assignments,public.mdm_apps_books_jobs,public.mdm_apps_books_notifications,public.mdm_apps_books_units,public.mdm_apps_books_webhook_auth_receipts,public.mdm_apps_books_webhook_eligibility,public.mdm_apps_books_webhook_endpoints,public.mdm_bootstrap_token_alarms,public.mdm_bootstrap_token_watches,public.mdm_certificate_auth_associations,public.mdm_cohort_desired_heads,public.mdm_cohort_desired_revisions,public.mdm_cohort_native_receipts,public.mdm_cohort_outbox,public.mdm_cohort_profile_roles,public.mdm_cohort_target_heads,public.mdm_command_queue_alarms,public.mdm_command_result_history,public.mdm_command_results,public.mdm_commands,public.mdm_correlation_resolutions,public.mdm_declaration_assets,public.mdm_declaration_assignments,public.mdm_declaration_operator_receipts,public.mdm_declaration_revisions,public.mdm_declaration_status_facts,public.mdm_declaration_status_ingest,public.mdm_declaration_status_reports,public.mdm_declarations,public.mdm_device_escrow,public.mdm_device_locations,public.mdm_devices,public.mdm_enrolment_declaration_manifests,public.mdm_enrolment_declarative_state,public.mdm_enrolment_device_facts,public.mdm_enrolment_queue,public.mdm_enrolment_retirement_receipts,public.mdm_enrolments,public.mdm_enterprise_application_deliveries,public.mdm_filevault_escrow_keys,public.mdm_filevault_prk_escrow,public.mdm_filevault_reveal_challenge_bindings,public.mdm_filevault_rotations,public.mdm_filevault_status,public.mdm_instance_credentials,public.mdm_inventory_facts,public.mdm_issued_access_rights,public.mdm_issued_access_rights_archive,public.mdm_issued_profile_identities,public.mdm_issued_profile_rights,public.mdm_layer_assignment_revisions,public.mdm_layer_assignments,public.mdm_layer_conflicts,public.mdm_layer_control,public.mdm_layer_control_receipts,public.mdm_layer_device_state,public.mdm_layer_enrolment_citations,public.mdm_layer_evaluations,public.mdm_layer_generation_entries,public.mdm_layer_group_priorities,public.mdm_layer_group_priority_revisions,public.mdm_layer_triggers,public.mdm_layer_units,public.mdm_profile_assignments,public.mdm_profile_command_ownership,public.mdm_profile_deliveries,public.mdm_profile_delivery_receipts,public.mdm_profile_document_payload_owners,public.mdm_profile_document_payloads,public.mdm_profile_document_profile_owners,public.mdm_profile_document_revisions,public.mdm_profile_documents,public.mdm_profile_intent_receipts,public.mdm_profile_issuance_receipts,public.mdm_profile_manifest_witnesses,public.mdm_profile_removal_receipts,public.mdm_profile_route_actions,public.mdm_profile_route_audit,public.mdm_profiles,public.mdm_push_custody,public.mdm_push_dispatch,public.mdm_push_onboarding_sessions,public.mdm_remote_operation_receipts,public.mdm_retired_device_channels,public.mdm_retired_profile_lineages,public.mdm_retirement_enrolments,public.mdm_retirement_identities,public.mdm_return_to_service_plans,public.mdm_return_to_service_wifi,public.mdm_scep_challenges,public.mdm_scep_identities,public.mdm_sealed_command_bodies,public.mdm_software_update_catalogue_snapshots,public.mdm_software_update_catalogue_state,public.mdm_update_latest_group_links,public.mdm_update_latest_group_resolutions,public.mdm_update_latest_intents,public.mdm_users,public.policy_device_heads,public.posture_rule_result_states,public.posture_verdict_states IN SHARE MODE NOWAIT;
END;
$$;
