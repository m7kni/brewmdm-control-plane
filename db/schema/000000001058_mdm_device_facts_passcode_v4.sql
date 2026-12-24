-- Retained typed DDM formats are immutable; v4 adds the iOS passcode booleans
-- (passcode.is-compliant, passcode.is-present). Older rows are not rewritten.
ALTER TABLE mdm_enrolment_device_facts DROP CONSTRAINT mdm_enrolment_device_facts_projection_version_check;
ALTER TABLE mdm_enrolment_device_facts ADD CONSTRAINT mdm_enrolment_device_facts_projection_version_check
    CHECK (projection_version IN (1, 2, 3, 4));
