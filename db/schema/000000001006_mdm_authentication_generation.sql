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
