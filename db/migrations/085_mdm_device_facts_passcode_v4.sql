-- brewmdm-migration: 085
-- from-digest: f9dc61c0780d0e6be47d30675e37366dde4b4eef8bbbf3cf0c3802d2f28c2b34
-- to-digest: 62bc584ebffc732d9c1e4f62393b646ec10f60360acdbc8907647fd07f896297

-- Retained typed DDM formats are immutable; v4 adds the iOS passcode booleans
-- (passcode.is-compliant, passcode.is-present). Older rows are not rewritten.
ALTER TABLE mdm_enrolment_device_facts DROP CONSTRAINT mdm_enrolment_device_facts_projection_version_check;
ALTER TABLE mdm_enrolment_device_facts ADD CONSTRAINT mdm_enrolment_device_facts_projection_version_check
    CHECK (projection_version IN (1, 2, 3, 4));
