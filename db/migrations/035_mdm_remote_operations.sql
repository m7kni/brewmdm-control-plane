-- brewmdm-migration: 035
-- from-digest: 625943ddb592651f1973c0bc748ecb41be8a29d5da4edfa8d10690dd8328df86
-- to-digest: 6bdaccc9a1af089acd57466f453db7a1ff9325c4fd540b1ee54151a63e54ee76

-- PRE-INT: root assigns the actual-parent migration/digest ledger.
-- Isolated token-free remote-operation receipts. Immutable, actor-scoped replay.
CREATE TABLE mdm_remote_operation_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    actor_user_id uuid NOT NULL REFERENCES users(id),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    response_json bytea NOT NULL CHECK (octet_length(response_json) BETWEEN 1 AND 4096),
    created_at timestamptz NOT NULL,
    CHECK (jsonb_typeof(convert_from(response_json, 'UTF8')::jsonb) = 'object')
);
REVOKE ALL ON mdm_remote_operation_receipts FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_remote_operation_receipts TO brewmdm_app;

-- Extend the actual predecessor, preserving every other event's constraints.
DO $remote_operation$
DECLARE
    old_expression text;
    constraint_name text;
BEGIN
    FOREACH constraint_name IN ARRAY ARRAY['audit_events_event_type_check', 'audit_events_actor_subject_check', 'audit_events_check'] LOOP
        SELECT pg_get_expr(conbin, conrelid) INTO STRICT old_expression
        FROM pg_constraint WHERE conrelid = 'audit_events'::regclass AND conname = constraint_name;
        EXECUTE format('ALTER TABLE audit_events DROP CONSTRAINT %I', constraint_name);
        EXECUTE format('ALTER TABLE audit_events ADD CONSTRAINT %I CHECK ((event_type <> ''mdm.remote-operation.requested'' AND (%s)) OR event_type = ''mdm.remote-operation.requested'') NOT VALID', constraint_name, old_expression);
    END LOOP;
END
$remote_operation$;

ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_remote_operation_check CHECK (
    event_type <> 'mdm.remote-operation.requested'
    OR (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object'
        AND data ?& ARRAY['schemaVersion','commandUuid','command']
        AND data - ARRAY['schemaVersion','commandUuid','command'] = '{}'::jsonb
        AND data->'schemaVersion' = '1'::jsonb
        AND jsonb_typeof(data->'commandUuid') = 'string'
        AND ((data->>'commandUuid')::uuid)::text = data->>'commandUuid'
        AND (data->>'commandUuid')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data->'command') = 'string'
        AND data->>'command' IN ('RestartDevice','ShutDownDevice','EnableRemoteDesktop','DisableRemoteDesktop','UnlockUserAccount')
    ) IS TRUE
) NOT VALID;
