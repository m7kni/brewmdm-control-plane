-- brewmdm-migration: 102
-- from-digest: 50b146dc6eb645da714ccd6a2edf9e5978a9856f21f81c2308c24b6c65293eea
-- to-digest: 39463acb61e87d0594e8b57b8f5e15c4d58bf20000c04f4fddcac5e0cea9bd94

-- Retained typed DDM formats are immutable; v5 adds the scalar iOS device
-- metadata the generated iOS status subscription collects (device identifiers,
-- model, operating-system family and marketing name, enhanced logging, Return
-- to Service and Shared iPad). Older rows are not rewritten.
ALTER TABLE mdm_enrolment_device_facts DROP CONSTRAINT mdm_enrolment_device_facts_projection_version_check;
ALTER TABLE mdm_enrolment_device_facts ADD CONSTRAINT mdm_enrolment_device_facts_projection_version_check
    CHECK (projection_version IN (1, 2, 3, 4, 5));
