-- brewmdm-migration: 096
-- from-digest: 419a667d568fbe3dcbe32e92abdc48f58a4034e188a922321bab6fe567d52c76
-- to-digest: 2fbc46b4a593f37cd3aba577a1f8e6c255a1f0127162bc7409c1227249f66310

-- The accepted enforce-latest resolution of each hardware group of a cohort.
-- A group is the cohort's devices whose hardware shares one highest installable
-- OS version, and group_key is that version, normalized. The accepted target is
-- the group's own prior: once stored, a re-resolution never moves its deadline
-- later except through an exact, acknowledged hold, so the deadline is pinned.
-- hardware lists the device identifiers the group covers; it also keeps a
-- device identifier whose devices are now offered only a lower version, so they
-- are held rather than moved down. device_ids keeps each device (enrolment) the
-- group has held until it is placed at or above group_key or leaves the cohort,
-- so a device whose hardware is briefly unknown is still caught by a later
-- downward move. A group with no members left is kept with
-- vacated_at set: re-resolution never deletes a row, so an enforced deadline is
-- never dropped by a change of membership. Only clearing the cohort's intent
-- removes its rows. The application role has no DELETE on this table.
CREATE TABLE mdm_update_latest_group_resolutions (
    role text NOT NULL REFERENCES mdm_update_latest_intents(role) ON DELETE CASCADE,
    group_key text NOT NULL CHECK (group_key ~ '^[0-9]+(\.[0-9]+)*$'),
    hardware text[] NOT NULL,
    device_ids text[] NOT NULL,
    resolved_os_version text NOT NULL,
    resolved_target_build text,
    resolved_builds text[] NOT NULL,
    resolved_posting_date text NOT NULL,
    resolved_anchor_date text NOT NULL,
    resolved_delay_days integer NOT NULL CHECK (resolved_delay_days >= 0),
    resolved_release_age_days integer NOT NULL CHECK (resolved_release_age_days >= 0),
    resolved_local_deadline text NOT NULL CHECK (resolved_local_deadline ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$'),
    resolved_at timestamptz NOT NULL,
    hold_after_deadline text CHECK (hold_after_deadline IS NULL OR (hold_after_deadline ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$' AND hold_after_deadline > resolved_local_deadline)),
    acknowledged_before_deadline text CHECK (acknowledged_before_deadline IS NULL OR acknowledged_before_deadline ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$'),
    acknowledged_after_deadline text CHECK (acknowledged_after_deadline IS NULL OR acknowledged_after_deadline ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$'),
    acknowledgement_reason text CHECK (acknowledgement_reason IS NULL OR btrim(acknowledgement_reason) <> ''),
    vacated_at timestamptz,
    PRIMARY KEY (role, group_key),
    CHECK (vacated_at IS NOT NULL OR (cardinality(hardware) > 0 AND cardinality(device_ids) > 0)),
    CHECK ((acknowledged_before_deadline IS NULL) = (acknowledged_after_deadline IS NULL)
       AND (acknowledged_before_deadline IS NULL) = (acknowledgement_reason IS NULL)),
    CHECK (acknowledged_after_deadline IS NULL OR acknowledged_after_deadline > acknowledged_before_deadline)
);
REVOKE ALL ON mdm_update_latest_group_resolutions FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON mdm_update_latest_group_resolutions TO brewmdm_app;
