-- brewmdm-migration: 042
-- from-digest: 3bf54823256320ae132bb22bcbbb064d8a8b5070314f3831b49e62d794352ec5
-- to-digest: 2e422c358f7b05b1c3faff19596e4f2e025dbe04d3d8dacc17da79654afe8087
ALTER TABLE mdm_devices
    ADD COLUMN platform text,
    ADD COLUMN model_family text,
    ADD COLUMN shared_ipad boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT mdm_devices_platform_check CHECK (platform IS NULL OR platform IN ('macos','ios')),
    ADD CONSTRAINT mdm_devices_model_family_check CHECK (model_family IS NULL OR model_family IN ('Mac','iPhone','iPad')),
    ADD CONSTRAINT mdm_devices_platform_model_family_check CHECK (
        (platform IS NULL AND model_family IS NULL) OR
        (platform IS NOT NULL AND model_family IS NOT NULL AND
         ((platform='macos' AND model_family='Mac') OR (platform='ios' AND model_family IN ('iPhone','iPad'))))),
    ADD CONSTRAINT mdm_devices_shared_ipad_platform_check CHECK (
        NOT shared_ipad OR (platform IS NOT NULL AND model_family IS NOT NULL AND platform='ios' AND model_family='iPad'));
ALTER TABLE mdm_enrolments ADD COLUMN ade boolean NOT NULL DEFAULT false;

-- Historical observations are not post-upgrade authority. Retain raw facts,
-- reports and provenance, but require clean evidence before Save/Assign.
-- Added platform/family columns start NULL. Leave every legacy device column
-- unchanged; the canonical view hides the retained version until identity is fresh.
ALTER TABLE mdm_declaration_status_ingest
    ADD COLUMN model_target_error_paths text[] NOT NULL DEFAULT ARRAY[]::text[],
    ADD CONSTRAINT mdm_declaration_status_ingest_model_target_error_paths_check CHECK (
        model_target_error_paths <@ ARRAY['device.model.family','device.model.identifier','device.operating-system.family','device.operating-system.version']::text[]
        AND array_position(model_target_error_paths,NULL) IS NULL
        AND cardinality(model_target_error_paths)<=4
        AND (cardinality(model_target_error_paths)=0 OR array_ndims(model_target_error_paths)=1));
UPDATE mdm_declaration_status_ingest
SET model_target_error_paths=ARRAY['device.model.family','device.model.identifier','device.operating-system.family','device.operating-system.version']::text[],
    last_applied_report_id=NULL;
GRANT UPDATE(model_target_error_paths) ON mdm_declaration_status_ingest TO brewmdm_app;

CREATE VIEW mdm_enrolment_validation_target AS
SELECT enrolment.id AS enrolment_id, enrolment.normalised_id, enrolment.device_channel_id,
       enrolment.user_channel_id, enrolment.enrolment_type, enrolment.enabled, enrolment.checked_out,
       device.platform, device.model_family,
       CASE device.platform WHEN 'macos' THEN 'macOS' WHEN 'ios' THEN 'iOS' ELSE NULL::text END AS operating_system,
       CASE WHEN device.platform IS NOT NULL THEN device.os_version ELSE NULL::text END AS os_version,
       CASE WHEN enrolment.user_channel_id IS NULL THEN 'device' ELSE 'user' END AS channel,
       CASE WHEN enrolment.enrolment_type IN ('user-enrollment','user-enrollment-device') THEN 'user'
            WHEN enrolment.supervised IS TRUE THEN 'supervised' ELSE 'device' END AS enrollment,
       CASE WHEN enrolment.user_channel_id IS NULL THEN 'system' ELSE 'user' END AS scope,
       (enrolment.supervised IS NOT NULL)::boolean AS supervision_known, (enrolment.supervised IS TRUE)::boolean AS supervised,
       enrolment.ade, device.shared_ipad
FROM mdm_enrolments enrolment JOIN mdm_devices device USING (device_channel_id);
REVOKE ALL ON mdm_enrolment_validation_target FROM PUBLIC;
GRANT SELECT ON mdm_enrolment_validation_target TO brewmdm_app;
GRANT UPDATE (platform,model_family) ON mdm_devices TO brewmdm_app;
-- Intentionally no application UPDATE grant for ade or shared_ipad.
