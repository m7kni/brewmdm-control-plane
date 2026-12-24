-- brewmdm-migration: 162
-- from-digest: f17002a6e9b25bf03461cbebc0b504d111f39f029692bfb8c81c3354c4408cfe
-- to-digest: f7a7b3c0b07b615b503c3391ea6e95651c070dd16656f442563b050ae4953545

-- Agent credential uses beside browser sessions (#1603). Each table below
-- recorded the browser session that made a change in a NOT NULL column. A
-- change an admitted agent credential makes records the exact credential use
-- (api_token_audit_events) instead, and exactly one of the two is present.

ALTER TABLE mdm_layer_group_priority_revisions ALTER COLUMN actor_session_id DROP NOT NULL;
ALTER TABLE mdm_layer_group_priority_revisions ADD COLUMN agent_use_id uuid REFERENCES api_token_audit_events(id);
ALTER TABLE mdm_layer_group_priority_revisions ADD CONSTRAINT mdm_layer_group_priority_revisions_actor_check CHECK (num_nonnulls(actor_session_id, agent_use_id) = 1);

ALTER TABLE mdm_layer_control_receipts ALTER COLUMN actor_session_id DROP NOT NULL;
ALTER TABLE mdm_layer_control_receipts ADD COLUMN agent_use_id uuid REFERENCES api_token_audit_events(id);
ALTER TABLE mdm_layer_control_receipts ADD CONSTRAINT mdm_layer_control_receipts_actor_check CHECK (num_nonnulls(actor_session_id, agent_use_id) = 1);

ALTER TABLE mdm_correlation_resolutions ALTER COLUMN actor_session_id DROP NOT NULL;
ALTER TABLE mdm_correlation_resolutions ADD COLUMN agent_use_id uuid REFERENCES api_token_audit_events(id);
ALTER TABLE mdm_correlation_resolutions ADD CONSTRAINT mdm_correlation_resolutions_actor_check CHECK (num_nonnulls(actor_session_id, agent_use_id) = 1);

ALTER TABLE brewfile_legacy_publication_adoptions ALTER COLUMN reviewed_session_id DROP NOT NULL;
ALTER TABLE brewfile_legacy_publication_adoptions ADD COLUMN agent_use_id uuid REFERENCES api_token_audit_events(id);
ALTER TABLE brewfile_legacy_publication_adoptions ADD CONSTRAINT brewfile_legacy_publication_adoptions_reviewer_check CHECK (num_nonnulls(reviewed_session_id, agent_use_id) = 1);

-- Agent credentials (operations.create) change the managed package catalogue
-- (#1603). A browser session still records its session ID; an agent grant
-- records the exact credential use instead, and its audit facts name the
-- credential (agentCredentialId, the token ID) where a session ID was required.
ALTER TABLE mdm_package_catalogue_delivery_attempts ALTER COLUMN queued_by_session_id DROP NOT NULL;
ALTER TABLE mdm_package_catalogue_delivery_attempts ADD COLUMN agent_use_id uuid REFERENCES api_token_audit_events(id);
ALTER TABLE mdm_package_catalogue_delivery_attempts ADD CHECK (num_nonnulls(queued_by_session_id, agent_use_id) = 1);

ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_package_catalogue_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_package_catalogue_check CHECK (
    CASE
        WHEN event_type NOT IN ('mdm.package-catalogue.item-created', 'mdm.package-catalogue.revision-admitted', 'mdm.package-catalogue.revision-refused', 'mdm.package-catalogue.revision-approved', 'mdm.package-catalogue.revision-promoted') THEN true
        WHEN jsonb_typeof(data) = 'object' THEN (
            actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND actor_device_id IS NULL
            AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND data->'schemaVersion' = '1'::jsonb
            AND jsonb_typeof(data->'itemId') = 'string'
                AND (data->>'itemId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'itemId' <> '00000000-0000-0000-0000-000000000000'
            AND data->>'itemId' = subject_id::text
            AND (data ? 'sessionId') <> (data ? 'agentCredentialId')
            AND jsonb_typeof(COALESCE(data->'sessionId', data->'agentCredentialId')) = 'string'
                AND (COALESCE(data->>'sessionId', data->>'agentCredentialId')) COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND COALESCE(data->>'sessionId', data->>'agentCredentialId') <> '00000000-0000-0000-0000-000000000000'
            AND CASE event_type
                WHEN 'mdm.package-catalogue.item-created' THEN
                    data ?& ARRAY['schemaVersion','itemId','installerIdentifier','publisherTeamId','targetBundleIdentifier']
                AND data - ARRAY['schemaVersion','itemId','sessionId','agentCredentialId','installerIdentifier','publisherTeamId','targetBundleIdentifier'] = '{}'::jsonb
                    AND jsonb_typeof(data->'installerIdentifier') = 'string'
                AND octet_length(data->>'installerIdentifier') BETWEEN 1 AND 255
                    AND jsonb_typeof(data->'publisherTeamId') = 'string'
                    AND (data->>'publisherTeamId') COLLATE "C" ~ '^[A-Z0-9]{10}$'
                    AND jsonb_typeof(data->'targetBundleIdentifier') = 'string'
                AND octet_length(data->>'targetBundleIdentifier') BETWEEN 1 AND 255
                WHEN 'mdm.package-catalogue.revision-admitted' THEN
                    data ?& ARRAY['schemaVersion','itemId','revisionId','revisionNumber','packageSha256','packageSize']
                AND data - ARRAY['schemaVersion','itemId','sessionId','agentCredentialId','revisionId','revisionNumber','packageSha256','packageSize'] = '{}'::jsonb
                    AND jsonb_typeof(data->'revisionId') = 'string'
                AND (data->>'revisionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'revisionId' <> '00000000-0000-0000-0000-000000000000'
                    AND jsonb_typeof(data->'packageSha256') = 'string'
                AND (data->>'packageSha256') COLLATE "C" ~ '^[0-9a-f]{64}$'
                    AND jsonb_typeof(data->'revisionNumber') = 'number'
                    AND (data->>'revisionNumber') ~ '^[1-9][0-9]{0,8}$'
                    AND jsonb_typeof(data->'packageSize') = 'number'
                    AND (data->>'packageSize') ~ '^[1-9][0-9]{0,18}$'
                WHEN 'mdm.package-catalogue.revision-refused' THEN
                    data ?& ARRAY['schemaVersion','itemId','reason']
                AND data - ARRAY['schemaVersion','itemId','sessionId','agentCredentialId','reason','packageSha256'] = '{}'::jsonb
                    AND data->'reason' IN ('"format"'::jsonb, '"integrity"'::jsonb, '"signature"'::jsonb, '"trust"'::jsonb, '"publisher"'::jsonb, '"identity"'::jsonb, '"target"'::jsonb, '"size"'::jsonb, '"declared-digest"'::jsonb)
                    AND (NOT (data ? 'packageSha256') OR (jsonb_typeof(data->'packageSha256') = 'string'
                AND (data->>'packageSha256') COLLATE "C" ~ '^[0-9a-f]{64}$'))
                WHEN 'mdm.package-catalogue.revision-approved' THEN
                    data ?& ARRAY['schemaVersion','itemId','revisionId','packageSha256']
                AND data - ARRAY['schemaVersion','itemId','sessionId','agentCredentialId','revisionId','packageSha256'] = '{}'::jsonb
                    AND jsonb_typeof(data->'revisionId') = 'string'
                AND (data->>'revisionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'revisionId' <> '00000000-0000-0000-0000-000000000000'
                    AND jsonb_typeof(data->'packageSha256') = 'string'
                AND (data->>'packageSha256') COLLATE "C" ~ '^[0-9a-f]{64}$'
                WHEN 'mdm.package-catalogue.revision-promoted' THEN
                    data ?& ARRAY['schemaVersion','itemId','revisionId','packageSha256']
                AND data - ARRAY['schemaVersion','itemId','sessionId','agentCredentialId','revisionId','packageSha256','previousRevisionId'] = '{}'::jsonb
                    AND jsonb_typeof(data->'revisionId') = 'string'
                AND (data->>'revisionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'revisionId' <> '00000000-0000-0000-0000-000000000000'
                    AND jsonb_typeof(data->'packageSha256') = 'string'
                AND (data->>'packageSha256') COLLATE "C" ~ '^[0-9a-f]{64}$'
                    AND (NOT (data ? 'previousRevisionId') OR (jsonb_typeof(data->'previousRevisionId') = 'string'
                AND (data->>'previousRevisionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'previousRevisionId' <> '00000000-0000-0000-0000-000000000000'))
                ELSE false
            END
        ) IS TRUE
        ELSE false
    END
) NOT VALID;

ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_package_catalogue_assignment_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_package_catalogue_assignment_check CHECK (
    CASE
        WHEN event_type NOT IN ('mdm.package-catalogue.assignment-set', 'mdm.package-catalogue.assignment-withdrawn') THEN true
        WHEN jsonb_typeof(data) = 'object' THEN (
            actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND actor_device_id IS NULL
            AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND data->'schemaVersion' = '1'::jsonb
            AND jsonb_typeof(data->'itemId') = 'string'
                AND (data->>'itemId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'itemId' <> '00000000-0000-0000-0000-000000000000'
            AND data->>'itemId' = subject_id::text
            AND (data ? 'sessionId') <> (data ? 'agentCredentialId')
            AND jsonb_typeof(COALESCE(data->'sessionId', data->'agentCredentialId')) = 'string'
                AND (COALESCE(data->>'sessionId', data->>'agentCredentialId')) COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND COALESCE(data->>'sessionId', data->>'agentCredentialId') <> '00000000-0000-0000-0000-000000000000'
            AND jsonb_typeof(data->'assignmentId') = 'string'
                AND (data->>'assignmentId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'assignmentId' <> '00000000-0000-0000-0000-000000000000'
            AND CASE event_type
                WHEN 'mdm.package-catalogue.assignment-set' THEN
                    data ?& ARRAY['schemaVersion','itemId','assignmentId','targetKind','targetId','versionPolicy']
                AND data - ARRAY['schemaVersion','itemId','sessionId','agentCredentialId','assignmentId','targetKind','targetId','versionPolicy','revisionId'] = '{}'::jsonb
                AND data->'targetKind' IN ('"enrolment"'::jsonb, '"group"'::jsonb)
                AND jsonb_typeof(data->'targetId') = 'string'
                AND (data->>'targetId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'targetId' <> '00000000-0000-0000-0000-000000000000'
                AND data->'versionPolicy' IN ('"fixed"'::jsonb, '"follow-approved"'::jsonb)
                AND (data->'versionPolicy' = '"fixed"'::jsonb) = (data ? 'revisionId')
                AND (NOT (data ? 'revisionId') OR (jsonb_typeof(data->'revisionId') = 'string'
                AND (data->>'revisionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'revisionId' <> '00000000-0000-0000-0000-000000000000'))
                WHEN 'mdm.package-catalogue.assignment-withdrawn' THEN
                    data ?& ARRAY['schemaVersion','itemId','assignmentId']
                AND data - ARRAY['schemaVersion','itemId','sessionId','agentCredentialId','assignmentId'] = '{}'::jsonb
                ELSE false
            END
        ) IS TRUE
        ELSE false
    END
) NOT VALID;

-- Delegated cohort previews and profile-role annotations. A browser row keeps
-- its historical session receipt (no foreign key, as before); an agent row
-- instead names the exact credential use that admitted it. Exactly one of the
-- two identifies the writer. The immutability triggers are untouched.
ALTER TABLE mdm_cohort_previews ALTER COLUMN session_id DROP NOT NULL;
ALTER TABLE mdm_cohort_previews ADD COLUMN agent_use_id uuid REFERENCES api_token_audit_events(id);
ALTER TABLE mdm_cohort_previews ADD CHECK (num_nonnulls(session_id, agent_use_id) = 1);

ALTER TABLE mdm_cohort_profile_roles ALTER COLUMN session_id DROP NOT NULL;
ALTER TABLE mdm_cohort_profile_roles ADD COLUMN agent_use_id uuid REFERENCES api_token_audit_events(id);
ALTER TABLE mdm_cohort_profile_roles ADD CHECK (num_nonnulls(session_id, agent_use_id) = 1);
