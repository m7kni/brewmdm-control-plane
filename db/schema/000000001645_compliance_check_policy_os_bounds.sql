-- Empty bounds keep the catalogue-based os-current check in existing revisions.
ALTER TABLE compliance_check_policy_revisions
    ADD COLUMN minimum_os_version text NOT NULL DEFAULT '',
    ADD COLUMN maximum_os_version text NOT NULL DEFAULT '';
