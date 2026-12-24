-- Dedicated system-extensions authoring provenance. Existing sources/kinds
-- retain their meanings; this adds no permission, route selector or flag.
ALTER TABLE mdm_profiles DROP CONSTRAINT mdm_profiles_source_check;
ALTER TABLE mdm_profiles ADD CONSTRAINT mdm_profiles_source_check
    CHECK (source IN ('raw_upload', 'editor_pppc', 'editor_filevault', 'layer_compiled', 'editor_sysext')) NOT VALID;
ALTER TABLE mdm_profile_deliveries DROP CONSTRAINT mdm_profile_deliveries_source_check;
ALTER TABLE mdm_profile_deliveries ADD CONSTRAINT mdm_profile_deliveries_source_check
    CHECK (source IN ('raw_upload', 'editor_pppc', 'editor_filevault', 'layer_compiled', 'editor_sysext')) NOT VALID;
ALTER TABLE mdm_profile_documents DROP CONSTRAINT mdm_profile_documents_editor_kind_check;
ALTER TABLE mdm_profile_documents ADD CONSTRAINT mdm_profile_documents_editor_kind_check
    CHECK (editor_kind IN ('pppc', 'filevault', 'sysext')) NOT VALID;
