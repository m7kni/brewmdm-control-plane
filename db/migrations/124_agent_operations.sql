-- brewmdm-migration: 124
-- from-digest: 33d8f54df746bb22c6780bff6f01bf34b5d6593944f6b9378a93ee8ec66d9e63
-- to-digest: fe014a91c7257658949ca994bd50b275494591a7e9c557ebfcd4d949e18d0d6b

ALTER TABLE api_token_scopes DROP CONSTRAINT api_token_scopes_scope_check;
ALTER TABLE api_token_scopes ADD CONSTRAINT api_token_scopes_scope_check
    CHECK (scope IN ('fleet-config:export','fleet-config:plan','fleet-config:apply','agent:operations'));

-- A grant use identifies the issuing Owner and the credential together.
-- Only the registered route pattern is retained, never request material.
ALTER TABLE api_token_audit_events ADD COLUMN request_operation text;
ALTER TABLE api_token_audit_events DROP CONSTRAINT api_token_audit_events_actor_check;
ALTER TABLE api_token_audit_events ADD CONSTRAINT api_token_audit_events_actor_check CHECK (
    (actor_kind = 'browser-user' AND actor_user_id IS NOT NULL AND actor_token_id IS NULL AND actor_scim_credential_id IS NULL AND request_operation IS NULL)
    OR (actor_kind = 'api-token' AND actor_token_id IS NOT NULL AND actor_scim_credential_id IS NULL AND actor_user_id IS NULL AND request_operation IS NULL)
    OR (actor_kind = 'api-token' AND operation = 'use' AND actor_token_id = subject_token_id AND actor_token_id IS NOT NULL AND actor_user_id IS NOT NULL AND actor_scim_credential_id IS NULL AND scopes = ARRAY['agent:operations'] AND request_operation IS NOT NULL)
    OR (actor_kind = 'scim-credential' AND operation = 'revoke' AND actor_user_id IS NULL AND actor_token_id IS NULL AND actor_scim_credential_id IS NOT NULL AND request_operation IS NULL)
);

CREATE TABLE api_agent_domain_events (
    event_id uuid PRIMARY KEY REFERENCES audit_events(id) ON DELETE CASCADE,
    use_event_id uuid NOT NULL REFERENCES api_token_audit_events(id)
);
CREATE INDEX api_agent_domain_events_use_idx ON api_agent_domain_events(use_event_id,event_id);
GRANT SELECT, INSERT ON api_agent_domain_events TO brewmdm_app;

-- Existing layer revisions retain their session FK. Delegated revisions and
-- package deliveries refer to the exact credential use that admitted them.
ALTER TABLE mdm_layer_assignment_revisions ALTER COLUMN actor_session_id DROP NOT NULL;
ALTER TABLE mdm_layer_assignment_revisions ADD COLUMN agent_use_id uuid REFERENCES api_token_audit_events(id);
ALTER TABLE mdm_layer_assignment_revisions ADD CHECK (num_nonnulls(actor_session_id, agent_use_id) = 1);
ALTER TABLE mdm_agent_package_deliveries ADD COLUMN agent_use_id uuid REFERENCES api_token_audit_events(id);
ALTER TABLE device_metadata_mutation_receipts ADD COLUMN agent_use_id uuid REFERENCES api_token_audit_events(id);
ALTER TABLE mdm_commands ADD COLUMN agent_use_id uuid REFERENCES api_token_audit_events(id);

-- Reapplying the issuing Owner's active source leaves its approval revision
-- intact. Reserve the agent's idempotency key against that exact revision.
CREATE TABLE mdm_agent_profile_noop_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    assignment_id uuid NOT NULL,
    revision bigint NOT NULL,
    agent_use_id uuid NOT NULL REFERENCES api_token_audit_events(id),
    FOREIGN KEY (assignment_id,revision) REFERENCES mdm_layer_assignment_revisions(assignment_id,revision) ON DELETE CASCADE
);
GRANT SELECT, INSERT ON mdm_agent_profile_noop_receipts TO brewmdm_app;

-- Persist the subject of a successful draft creation in the creation transaction.
CREATE TABLE api_agent_brewfile_creations (
    use_event_id uuid PRIMARY KEY REFERENCES api_token_audit_events(id),
    brewfile_id uuid NOT NULL UNIQUE
);
GRANT SELECT, INSERT ON api_agent_brewfile_creations TO brewmdm_app;
ALTER TABLE audit_events DROP CONSTRAINT audit_events_brewfile_source_revised_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_brewfile_source_revised_check CHECK (
    event_type <> 'brewfile.source-revised' OR (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object'
        AND data ?& ARRAY['previousRevision','configurationRevision','sourceDigest']
        AND data - ARRAY['agentCredentialId','sessionId','previousRevision','configurationRevision','sourceDigest'] = '{}'::jsonb
        AND (data ? 'sessionId') <> (data ? 'agentCredentialId')
        AND jsonb_typeof(COALESCE(data->'sessionId',data->'agentCredentialId')) = 'string'
        AND COALESCE(data->>'sessionId',data->>'agentCredentialId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND jsonb_typeof(data->'previousRevision') = 'number'
        AND jsonb_typeof(data->'configurationRevision') = 'number'
        AND (data->>'previousRevision')::numeric > 0
        AND trunc((data->>'previousRevision')::numeric) = (data->>'previousRevision')::numeric
        AND (data->>'configurationRevision')::numeric = (data->>'previousRevision')::numeric + 1
        AND (data->>'configurationRevision')::numeric <= 9007199254740991
        AND jsonb_typeof(data->'sourceDigest') = 'string'
        AND data->>'sourceDigest' ~ '^[0-9a-f]{64}$'
    ) IS TRUE
);

-- Pair the admitted operation with its committed resource, including resources
-- whose domain-specific evidence lives outside the shared audit_events table.
CREATE TABLE api_agent_resource_effects (
    use_event_id uuid PRIMARY KEY REFERENCES api_token_audit_events(id) ON DELETE CASCADE,
    resource_id uuid NOT NULL
);
GRANT SELECT, INSERT ON api_agent_resource_effects TO brewmdm_app;

ALTER TABLE mdm_profile_intent_receipts
    ADD COLUMN agent_use_id uuid REFERENCES api_token_audit_events(id),
    DROP CONSTRAINT mdm_profile_intent_receipts_layer_actor_check;
ALTER TABLE mdm_profile_intent_receipts
    ADD CONSTRAINT mdm_profile_intent_receipts_layer_actor_check CHECK (
        (authority = 'layer_composition' AND actor_user_id IS NULL AND actor_session_id IS NULL
            AND layer_evaluation_id IS NOT NULL AND agent_use_id IS NULL)
        OR (authority <> 'layer_composition' AND actor_user_id IS NOT NULL AND actor_session_id IS NOT NULL
            AND layer_evaluation_id IS NULL AND agent_use_id IS NULL)
        OR (authority = 'operations.create' AND actor_user_id IS NOT NULL AND actor_session_id IS NULL
            AND layer_evaluation_id IS NULL AND agent_use_id IS NOT NULL AND desired_present)
    );
