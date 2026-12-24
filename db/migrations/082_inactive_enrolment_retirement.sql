-- brewmdm-migration: 082
-- from-digest: 52914dbd2e817943fb330c8b0cdbeac4cd83589d36c29593e7157d417d95a989
-- to-digest: 48660a2f0585182cd8dbe2e441187327e7156343857bbba5d60d84732926d000
-- Owner-set inactivity threshold for reviewed retirement of idle MDM enrolments.
-- Default off (threshold_days = 0). The numeric day bounds live in
-- api/admin-api-limits.v1.json, never in this schema. Retirement itself goes
-- through the existing enrolment retirement service; nothing here retires,
-- deletes or erases anything.
CREATE TABLE mdm_inactive_retirement_settings (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    threshold_days integer NOT NULL DEFAULT 0 CHECK (threshold_days >= 0),
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    updated_by_user_id uuid REFERENCES users(id),
    updated_at timestamptz,
    CHECK ((revision = 0) = (updated_by_user_id IS NULL AND updated_at IS NULL))
);
INSERT INTO mdm_inactive_retirement_settings(singleton) VALUES (true);

-- Static device groups whose members are never offered for retirement.
CREATE TABLE mdm_inactive_retirement_excluded_groups (
    group_id uuid PRIMARY KEY REFERENCES device_groups(id)
);

-- Last MDM connect per enrolment, Idle polls included. mdm_enrolments.last_seen_at
-- moves only at Authenticate and TokenUpdate, so it cannot show that a device is
-- still connecting. The connect path writes this row at most about once an hour,
-- inside the connect transaction. It is a separate table so a connect never updates
-- mdm_enrolments (whose row-movement trigger feeds the cohort source ledger).
CREATE TABLE mdm_enrolment_connects (
    enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    last_connect_at timestamptz NOT NULL
);

REVOKE ALL ON mdm_inactive_retirement_settings, mdm_inactive_retirement_excluded_groups, mdm_enrolment_connects FROM PUBLIC;
GRANT SELECT, UPDATE ON mdm_inactive_retirement_settings TO brewmdm_app;
GRANT SELECT, INSERT, DELETE ON mdm_inactive_retirement_excluded_groups TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE (last_connect_at) ON mdm_enrolment_connects TO brewmdm_app;
