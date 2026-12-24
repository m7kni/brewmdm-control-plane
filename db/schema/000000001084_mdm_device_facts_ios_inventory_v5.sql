-- Retained typed DDM formats are immutable; v5 adds the scalar iOS device
-- metadata the generated iOS status subscription collects (device identifiers,
-- model, operating-system family and marketing name, enhanced logging, Return
-- to Service and Shared iPad). Older rows are not rewritten.
ALTER TABLE mdm_enrolment_device_facts DROP CONSTRAINT mdm_enrolment_device_facts_projection_version_check;
ALTER TABLE mdm_enrolment_device_facts ADD CONSTRAINT mdm_enrolment_device_facts_projection_version_check
    CHECK (projection_version IN (1, 2, 3, 4, 5));
