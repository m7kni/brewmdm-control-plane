-- brewmdm-migration: 222
-- from-digest: 609a0decc6f2f5373f90653f0c4577b4bd871ad5e289221cb8f8207a6a5ef783
-- to-digest: a0df42d9b1a76ad17512b62c10e4beee444ebea54053cefe8301265c8878603f

-- Defaults are local to the ADE server account. Platform is checked against
-- the recorded definition when an administrator sets a default.
CREATE TABLE mdm_ade_profile_defaults (
    server_id varchar(255) NOT NULL,
    platform text NOT NULL CHECK (platform IN ('macos', 'ios', 'ipados')),
    profile_uuid varchar(255) NOT NULL,
    PRIMARY KEY (server_id, platform),
    FOREIGN KEY (server_id, profile_uuid) REFERENCES mdm_ade_profiles (server_id, profile_uuid)
);

-- The sync transaction queues each new device at most once. The profile is
-- chosen at discovery; a later change to the setting affects later arrivals.
CREATE TABLE mdm_ade_default_assignments (
    server_id varchar(255) NOT NULL,
    serial_number varchar(127) NOT NULL,
    profile_uuid varchar(255) NOT NULL,
    change_id uuid REFERENCES mdm_ade_profile_changes (id),
    PRIMARY KEY (server_id, serial_number),
    FOREIGN KEY (server_id, profile_uuid) REFERENCES mdm_ade_profiles (server_id, profile_uuid)
);
CREATE INDEX mdm_ade_default_assignments_pending ON mdm_ade_default_assignments (server_id, profile_uuid, serial_number) WHERE change_id IS NULL;

-- Automated requests have no human actor. Human requests still record theirs.
ALTER TABLE mdm_ade_profile_changes ALTER COLUMN requested_by_user_id DROP NOT NULL;
ALTER TABLE mdm_ade_profile_changes ADD CONSTRAINT mdm_ade_profile_changes_system_assign_only
    CHECK (requested_by_user_id IS NOT NULL OR kind = 'assign');

-- The editor attributes a default change to its intents, not the other way
-- around. Enrolment evidence never depends on editor changes or their actors.
CREATE TABLE mdm_ade_default_assignment_intents (
    intent_id uuid PRIMARY KEY REFERENCES mdm_ade_assignment_intents (intent_id),
    change_id uuid NOT NULL REFERENCES mdm_ade_profile_changes (id)
);
CREATE INDEX mdm_ade_default_assignment_intents_change ON mdm_ade_default_assignment_intents (change_id);

REVOKE ALL ON mdm_ade_profile_defaults, mdm_ade_default_assignments, mdm_ade_default_assignment_intents FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON mdm_ade_profile_defaults TO brewmdm_app;
GRANT UPDATE (profile_uuid) ON mdm_ade_profile_defaults TO brewmdm_app;
GRANT SELECT, INSERT ON mdm_ade_default_assignments, mdm_ade_default_assignment_intents TO brewmdm_app;
GRANT UPDATE (change_id) ON mdm_ade_default_assignments TO brewmdm_app;

ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_ade_profile_change_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_ade_profile_change_check CHECK (
    event_type NOT IN ('mdm.ade-profile.change-requested', 'mdm.ade-profile.change-resolved') OR (
        actor_device_id IS NULL
        AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data) = 'object'
        AND data -> 'schemaVersion' = '1'::jsonb
        AND jsonb_typeof(data -> 'kind') = 'string'
        AND CASE WHEN data ->> 'kind' = 'default-assign' THEN actor_user_id IS NULL
            ELSE actor_user_id IS NOT NULL AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid END
        AND CASE WHEN data ->> 'kind' IN ('default-set', 'default-clear') THEN
            event_type = 'mdm.ade-profile.change-resolved'
            AND data ?& ARRAY['schemaVersion', 'kind', 'platform']
            AND data - ARRAY['schemaVersion', 'kind', 'platform'] = '{}'::jsonb
            AND data ->> 'platform' IN ('macos', 'ios', 'ipados')
        ELSE
            data ->> 'kind' IN ('define', 'assign', 'default-assign')
            AND jsonb_typeof(data -> 'deviceCount') = 'number'
            AND data ->> 'deviceCount' ~ '^(0|[1-9][0-9]{0,8})$'
            AND (data ->> 'kind' = 'define') = (data ->> 'deviceCount' = '0')
            AND CASE event_type
                WHEN 'mdm.ade-profile.change-requested' THEN
                    data ?& ARRAY['schemaVersion', 'kind', 'deviceCount']
                    AND data - ARRAY['schemaVersion', 'kind', 'deviceCount'] = '{}'::jsonb
                WHEN 'mdm.ade-profile.change-resolved' THEN
                    data ?& ARRAY['schemaVersion', 'kind', 'deviceCount', 'assignedCount', 'outcome', 'cause']
                    AND data - ARRAY['schemaVersion', 'kind', 'deviceCount', 'assignedCount', 'outcome', 'cause'] = '{}'::jsonb
                    AND jsonb_typeof(data -> 'assignedCount') = 'number'
                    AND data ->> 'assignedCount' ~ '^(0|[1-9][0-9]{0,8})$'
                    AND data ->> 'outcome' IN ('completed', 'partial', 'refused', 'unknown')
                    AND CASE WHEN data ->> 'outcome' = 'completed'
                        THEN jsonb_typeof(data -> 'cause') = 'null'
                        WHEN data ->> 'outcome' = 'partial' AND jsonb_typeof(data -> 'cause') = 'null'
                        THEN true
                        ELSE jsonb_typeof(data -> 'cause') = 'string'
                            AND data ->> 'cause' IN ('authority-lost', 'account-changed', 'credential', 'terms-not-signed', 'sync-failed', 'invalid', 'device-unavailable', 'rejected', 'no-device-accepted', 'upstream', 'invalid-response', 'cancelled', 'storage', 'interrupted') END
                ELSE false
            END
        END
    ) IS TRUE
) NOT VALID;
