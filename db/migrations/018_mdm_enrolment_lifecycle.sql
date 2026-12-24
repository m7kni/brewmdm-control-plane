-- brewmdm-migration: 018
-- from-digest: a9ce725e254791ead788cd78997af97005761a942e8aa59069531179480507f2
-- to-digest: e9f8fafd85caf17c7364973a4b05eb91d56f1c68cd08a85013a193b3e7c42a7e
-- Terminal, append-only lifecycle provenance. No application restore contract.
CREATE TABLE mdm_profile_issuance_receipts (
    id uuid PRIMARY KEY,
    schema_version integer NOT NULL DEFAULT 1 CHECK (schema_version = 1),
    idempotency_digest bytea NOT NULL UNIQUE CHECK (octet_length(idempotency_digest) = 32),
    actor_user_id uuid NOT NULL REFERENCES users(id),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    challenge_sha256 bytea NOT NULL UNIQUE REFERENCES mdm_issued_profile_rights(challenge_sha256) CHECK (octet_length(challenge_sha256) = 32),
    profile_uuid uuid NOT NULL UNIQUE,
    mdm_uuid uuid NOT NULL UNIQUE,
    scep_uuid uuid NOT NULL UNIQUE,
    profile_sha256 bytea NOT NULL CHECK (octet_length(profile_sha256) = 32),
    access_rights integer NOT NULL CHECK (access_rights = 8191),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at = issued_at + interval '15 minutes')
);

CREATE TABLE mdm_enrolment_retirement_receipts (
    id uuid PRIMARY KEY,
    schema_version integer NOT NULL DEFAULT 1 CHECK (schema_version = 1),
    idempotency_digest bytea NOT NULL UNIQUE CHECK (octet_length(idempotency_digest) = 32),
    actor_user_id uuid NOT NULL REFERENCES users(id),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    target_enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id),
    device_channel_id varchar(255) NOT NULL REFERENCES mdm_devices(device_channel_id),
    retired_at timestamptz NOT NULL,
    enrolment_count integer NOT NULL CHECK (enrolment_count BETWEEN 1 AND 1024),
    identity_count integer NOT NULL CHECK (identity_count BETWEEN 1 AND 4096),
    lineage_count integer NOT NULL CHECK (lineage_count BETWEEN 1 AND 4096),
    parked_command_count bigint NOT NULL CHECK (parked_command_count >= 0)
);

CREATE TABLE mdm_retired_device_channels (
    device_channel_id varchar(255) PRIMARY KEY REFERENCES mdm_devices(device_channel_id),
    retirement_id uuid NOT NULL UNIQUE REFERENCES mdm_enrolment_retirement_receipts(id),
    retired_at timestamptz NOT NULL
);
CREATE TABLE mdm_retired_profile_lineages (
    challenge_sha256 bytea PRIMARY KEY REFERENCES mdm_issued_profile_rights(challenge_sha256) CHECK (octet_length(challenge_sha256) = 32),
    retirement_id uuid NOT NULL REFERENCES mdm_enrolment_retirement_receipts(id),
    retired_at timestamptz NOT NULL
);
CREATE TABLE mdm_retirement_enrolments (
    retirement_id uuid NOT NULL REFERENCES mdm_enrolment_retirement_receipts(id),
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id),
    PRIMARY KEY (retirement_id, enrolment_id)
);
CREATE TABLE mdm_retirement_identities (
    retirement_id uuid NOT NULL REFERENCES mdm_enrolment_retirement_receipts(id),
    certificate_sha256 bytea NOT NULL REFERENCES mdm_scep_identities(certificate_sha256) CHECK (octet_length(certificate_sha256) = 32),
    PRIMARY KEY (retirement_id, certificate_sha256)
);
REVOKE ALL ON mdm_profile_issuance_receipts, mdm_enrolment_retirement_receipts,
    mdm_retired_device_channels, mdm_retired_profile_lineages,
    mdm_retirement_enrolments, mdm_retirement_identities FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_profile_issuance_receipts, mdm_enrolment_retirement_receipts,
    mdm_retired_device_channels, mdm_retired_profile_lineages,
    mdm_retirement_enrolments, mdm_retirement_identities TO brewmdm_app;
GRANT SELECT ON mdm_retired_device_channels, mdm_retired_profile_lineages,
    mdm_issued_profile_identities TO brewmdm_mdm_assets;

-- Extend the actual predecessor constraints, retaining every existing variant.
-- These statements change only constraints, never hide table/column DDL from sqlc.
DO $lifecycle$
DECLARE
    old_expression text;
    constraint_name text;
BEGIN
    FOREACH constraint_name IN ARRAY ARRAY['audit_events_event_type_check', 'audit_events_actor_subject_check', 'audit_events_check'] LOOP
        SELECT pg_get_expr(conbin, conrelid) INTO STRICT old_expression
        FROM pg_constraint WHERE conrelid = 'audit_events'::regclass AND conname = constraint_name;
        EXECUTE format('ALTER TABLE audit_events DROP CONSTRAINT %I', constraint_name);
        EXECUTE format('ALTER TABLE audit_events ADD CONSTRAINT %I CHECK ((event_type NOT IN (''mdm.enrolment-profile.issued'',''mdm.enrolment.retired'') AND (%s)) OR event_type IN (''mdm.enrolment-profile.issued'',''mdm.enrolment.retired'')) NOT VALID', constraint_name, old_expression);
    END LOOP;
END
$lifecycle$;

ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_lifecycle_check CHECK (
    event_type NOT IN ('mdm.enrolment-profile.issued', 'mdm.enrolment.retired')
    OR (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
        AND (
            (event_type = 'mdm.enrolment-profile.issued'
             AND data ?& ARRAY['schemaVersion','profileUuid','profileSha256','accessRights','issuedAt','expiresAt']
             AND data - ARRAY['schemaVersion','profileUuid','profileSha256','accessRights','issuedAt','expiresAt'] = '{}'::jsonb
             AND jsonb_typeof(data->'profileUuid') = 'string'
             AND ((data->>'profileUuid')::uuid)::text = data->>'profileUuid'
             AND (data->>'profileUuid')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
             AND jsonb_typeof(data->'profileSha256') = 'string' AND data->>'profileSha256' ~ '^[0-9a-f]{64}$'
             AND data->'accessRights' = '8191'::jsonb
             AND jsonb_typeof(data->'issuedAt') = 'string' AND data->>'issuedAt' ~ 'Z$'
             AND (data->>'issuedAt')::timestamptz = occurred_at
             AND jsonb_typeof(data->'expiresAt') = 'string' AND data->>'expiresAt' ~ 'Z$'
             AND (data->>'expiresAt')::timestamptz = occurred_at + interval '15 minutes')
            OR (event_type = 'mdm.enrolment.retired'
             AND data ?& ARRAY['schemaVersion','targetEnrolmentId','enrolmentCount','identityCount','lineageCount','parkedCommandCount','identityDisposition','retiredAt']
             AND data - ARRAY['schemaVersion','targetEnrolmentId','enrolmentCount','identityCount','lineageCount','parkedCommandCount','identityDisposition','retiredAt'] = '{}'::jsonb
             AND jsonb_typeof(data->'targetEnrolmentId') = 'string'
             AND ((data->>'targetEnrolmentId')::uuid)::text = data->>'targetEnrolmentId'
             AND (data->>'targetEnrolmentId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
             AND jsonb_typeof(data->'enrolmentCount') = 'number' AND data->>'enrolmentCount' ~ '^[0-9]+$' AND (data->>'enrolmentCount')::integer BETWEEN 1 AND 1024
             AND jsonb_typeof(data->'identityCount') = 'number' AND data->>'identityCount' ~ '^[0-9]+$' AND (data->>'identityCount')::integer BETWEEN 1 AND 4096
             AND jsonb_typeof(data->'lineageCount') = 'number' AND data->>'lineageCount' ~ '^[0-9]+$' AND (data->>'lineageCount')::integer BETWEEN 1 AND 4096
             AND jsonb_typeof(data->'parkedCommandCount') = 'number' AND data->>'parkedCommandCount' ~ '^[0-9]+$' AND (data->>'parkedCommandCount')::bigint >= 0
             AND data->>'identityDisposition' = 'retired-enrolment-denied'
             AND jsonb_typeof(data->'retiredAt') = 'string' AND data->>'retiredAt' ~ 'Z$'
             AND (data->>'retiredAt')::timestamptz = occurred_at)
        )
    ) IS TRUE
) NOT VALID;
