-- brewmdm-migration: 336
-- from-digest: 37f0c7f444b31225fd5682e515591485efa7c9113a4564dd8c8e51731617a881
-- to-digest: 1e67a80f20bd70d011f385cdb2c65832a712ffe60ddb7b14333807a00a28a587
-- A restored version is another immutable record of an earlier payload.
-- Only an exact copy of that declaration's earlier content may repeat a digest.
ALTER TABLE mdm_declaration_revisions
    DROP CONSTRAINT mdm_declaration_revisions_declaration_id_payload_digest_key,
    ADD COLUMN restored_from uuid,
    ADD CONSTRAINT mdm_declaration_revision_content UNIQUE (id, declaration_id, payload_digest),
    ADD CONSTRAINT mdm_declaration_revision_copy CHECK (restored_from IS NULL OR (restored_from <> id AND author_user_id IS NOT NULL)),
    ADD CONSTRAINT mdm_declaration_revision_source FOREIGN KEY (restored_from, declaration_id, payload_digest)
        REFERENCES mdm_declaration_revisions (id, declaration_id, payload_digest);
CREATE UNIQUE INDEX mdm_declaration_original_payload
    ON mdm_declaration_revisions (declaration_id, payload_digest) WHERE restored_from IS NULL;

INSERT INTO audit_event_types (event_type) VALUES
    ('mdm.profile.revision-values-read'), ('mdm.configuration.effective-values-read');
ALTER TABLE audit_events ADD CONSTRAINT audit_events_configuration_value_view CHECK (
    CASE WHEN event_type = 'mdm.profile.revision-values-read' THEN (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
        AND data - ARRAY['schemaVersion', 'fromRevisionId', 'toRevisionId'] = '{}'::jsonb
        AND (data->>'fromRevisionId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND (data->>'toRevisionId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND (data->>'fromRevisionId') <> '00000000-0000-0000-0000-000000000000'
        AND (data->>'toRevisionId') <> '00000000-0000-0000-0000-000000000000'
    ) IS TRUE
    WHEN event_type = 'mdm.configuration.effective-values-read' THEN (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND data = '{"schemaVersion":1}'::jsonb
    ) IS TRUE
    ELSE true END
);
