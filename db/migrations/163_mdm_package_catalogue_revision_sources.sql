-- brewmdm-migration: 163
-- from-digest: f7a7b3c0b07b615b503c3391ea6e95651c070dd16656f442563b050ae4953545
-- to-digest: 8c380733bf27e5b391ca02ebc7b1c1fd351b54491338bc38e470da879824d7aa

-- Signed package catalogue in production (#1606): a revision admitted from a
-- versioned vendor HTTPS URL records that URL, and a Mac is sent there with the
-- verified SHA-256 in its manifest. A revision with no source URL waits for
-- hosted delivery. The URL is set when the revision is recorded and, like every
-- other revision column except its one approval, never changes.
ALTER TABLE mdm_package_catalogue_revisions ADD COLUMN source_url text
    CONSTRAINT mdm_package_catalogue_revisions_source_url_check CHECK (
        source_url IS NULL
        OR (octet_length(source_url) <= 2048
            AND source_url COLLATE "C" ~ '^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/[^?#[:space:][:cntrl:]]+$')
    );

-- An import from a vendor URL that delivers no package is audited like a
-- refused upload: reason source-unavailable, or source-address when the URL
-- led to a non-public address. The catalogue fact check is restated with
-- those two reasons added and nothing else changed.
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
                    AND data->'reason' IN ('"format"'::jsonb, '"integrity"'::jsonb, '"signature"'::jsonb, '"trust"'::jsonb, '"publisher"'::jsonb, '"identity"'::jsonb, '"target"'::jsonb, '"size"'::jsonb, '"declared-digest"'::jsonb, '"source-unavailable"'::jsonb, '"source-address"'::jsonb)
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