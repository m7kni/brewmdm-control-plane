-- brewmdm-migration: 043
-- from-digest: 2e422c358f7b05b1c3faff19596e4f2e025dbe04d3d8dacc17da79654afe8087
-- to-digest: 295269f456531bf821d7c5cfdd245ff37f69a25024e4d215c292d39f231146d8
-- NULL legacy attribution remains unproven; never infer it from clocks or identity.
ALTER TABLE mdm_devices ADD COLUMN authentication_generation uuid;
ALTER TABLE mdm_declaration_status_reports ADD COLUMN authentication_generation uuid;
ALTER TABLE mdm_enrolment_device_facts ADD COLUMN authentication_generation uuid;
ALTER TABLE mdm_declaration_status_ingest ADD COLUMN authentication_generation uuid;
ALTER TABLE mdm_declaration_status_reports
    DROP CONSTRAINT mdm_declaration_status_reports_enrolment_id_report_digest_key,
    ADD CONSTRAINT mdm_declaration_status_reports_generation_digest_key
        UNIQUE NULLS NOT DISTINCT (enrolment_id, report_digest, authentication_generation);
GRANT UPDATE (authentication_generation) ON mdm_devices TO brewmdm_app;
GRANT UPDATE (authentication_generation) ON mdm_enrolment_device_facts TO brewmdm_app;
GRANT UPDATE (authentication_generation) ON mdm_declaration_status_ingest TO brewmdm_app;
