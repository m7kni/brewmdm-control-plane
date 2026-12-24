-- brewmdm-migration: 084
-- from-digest: bcb8150c51ca40d37ccbd79d838b3648fced48143c66dd9209e8caad4ff844b3
-- to-digest: f9dc61c0780d0e6be47d30675e37366dde4b4eef8bbbf3cf0c3802d2f28c2b34

-- Cohort-level "enforce the newest release N days after it is posted or the
-- policy is set" intent and the last resolution accepted for it. Apple's schema
-- has only softwareupdate.enforcement.specific, so the intent is resolved into
-- a specific target by the server; the accepted resolution is the prior that a
-- re-resolution compares with so it never silently extends a deadline.
-- The delay's upper bound is api/admin-api-limits.v1.json, not this table.
CREATE TABLE mdm_update_latest_intents (
    role text PRIMARY KEY CHECK (role IN ('laptop','server')),
    delay_days integer NOT NULL CHECK (delay_days >= 0),
    deadline_local_time text NOT NULL CHECK (deadline_local_time ~ '^([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$'),
    major_upgrades text NOT NULL DEFAULT 'exclude' CHECK (major_upgrades IN ('exclude','include')),
    intent_revision bigint NOT NULL CHECK (intent_revision > 0),
    resolution_revision bigint NOT NULL DEFAULT 0 CHECK (resolution_revision >= 0),
    set_by_user_id uuid REFERENCES users(id),
    set_at timestamptz NOT NULL,
    resolved_os_version text,
    resolved_target_build text,
    resolved_builds text[],
    resolved_posting_date text,
    resolved_anchor_date text,
    resolved_delay_days integer,
    resolved_release_age_days integer CHECK (resolved_release_age_days IS NULL OR resolved_release_age_days >= 0),
    resolved_local_deadline text,
    resolved_at timestamptz,
    resolved_acknowledgement_reason text CHECK (resolved_acknowledgement_reason IS NULL OR btrim(resolved_acknowledgement_reason) <> ''),
    CHECK ((resolved_os_version IS NULL) = (resolved_builds IS NULL)
       AND (resolved_os_version IS NULL) = (resolved_posting_date IS NULL)
       AND (resolved_os_version IS NULL) = (resolved_anchor_date IS NULL)
       AND (resolved_os_version IS NULL) = (resolved_delay_days IS NULL)
       AND (resolved_os_version IS NULL) = (resolved_release_age_days IS NULL)
       AND (resolved_os_version IS NULL) = (resolved_local_deadline IS NULL)
       AND (resolved_os_version IS NULL) = (resolved_at IS NULL)),
    CHECK (resolved_os_version IS NOT NULL OR (resolved_target_build IS NULL AND resolved_acknowledgement_reason IS NULL))
);
REVOKE ALL ON mdm_update_latest_intents FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON mdm_update_latest_intents TO brewmdm_app;
