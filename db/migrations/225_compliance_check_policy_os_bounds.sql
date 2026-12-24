-- brewmdm-migration: 225
-- from-digest: 209ca97eeace623fafee63d761269288b8fe9cf887e7714738568be28eefad90
-- to-digest: 66f0d5cd5fa7901d9022e0ce99af0adfa517733f030d0f3fa88664f6c51b6d45

-- Empty bounds keep the catalogue-based os-current check in existing revisions.
ALTER TABLE compliance_check_policy_revisions
    ADD COLUMN minimum_os_version text NOT NULL DEFAULT '',
    ADD COLUMN maximum_os_version text NOT NULL DEFAULT '';
