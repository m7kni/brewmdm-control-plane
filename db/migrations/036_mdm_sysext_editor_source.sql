-- brewmdm-migration: 036
-- from-digest: 6bdaccc9a1af089acd57466f453db7a1ff9325c4fd540b1ee54151a63e54ee76
-- to-digest: 10c99ad8f0b9bd8911770713a13083039197a76cc4133e0aa9fa14c580c71d41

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
