-- FileVault recovery material is sealed under the instance DEK. Public
-- certificate bytes may be served to devices; private keys and PRKs may not.
ALTER TABLE mdm_profiles DROP CONSTRAINT mdm_profiles_source_check;
ALTER TABLE mdm_profiles ADD CONSTRAINT mdm_profiles_source_check
    CHECK (source IN ('raw_upload', 'editor_pppc', 'editor_filevault')) NOT VALID;
ALTER TABLE mdm_profile_deliveries DROP CONSTRAINT mdm_profile_deliveries_source_check;
ALTER TABLE mdm_profile_deliveries ADD CONSTRAINT mdm_profile_deliveries_source_check
    CHECK (source IN ('raw_upload', 'editor_pppc', 'editor_filevault')) NOT VALID;

ALTER TABLE mdm_profile_documents ADD COLUMN editor_kind text NOT NULL DEFAULT 'pppc';
ALTER TABLE mdm_profile_documents ADD CONSTRAINT mdm_profile_documents_editor_kind_check
    CHECK (editor_kind IN ('pppc', 'filevault')) NOT VALID;
CREATE UNIQUE INDEX mdm_profile_documents_filevault_enrolment_idx
    ON mdm_profile_documents (enrolment_id) WHERE editor_kind = 'filevault';

CREATE TABLE mdm_filevault_escrow_keys (
    id uuid PRIMARY KEY,
    epoch bigint NOT NULL UNIQUE CHECK (epoch > 0),
    state text NOT NULL CHECK (state IN ('active', 'decrypt_only')),
    certificate_der bytea NOT NULL CHECK (octet_length(certificate_der) > 0),
    certificate_digest bytea NOT NULL CHECK (octet_length(certificate_digest) = 32),
    dek_generation integer NOT NULL CHECK (dek_generation = 1),
    aad_version smallint NOT NULL CHECK (aad_version = 1),
    key_nonce bytea NOT NULL CHECK (octet_length(key_nonce) = 12),
    key_ciphertext bytea NOT NULL CHECK (octet_length(key_ciphertext) > 0),
    key_tag bytea NOT NULL CHECK (octet_length(key_tag) = 16),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE UNIQUE INDEX mdm_filevault_one_active_escrow_key_idx
    ON mdm_filevault_escrow_keys (state) WHERE state = 'active';

CREATE TABLE mdm_profile_document_payloads (
    document_id uuid NOT NULL REFERENCES mdm_profile_documents(id) ON DELETE RESTRICT,
    revision_id uuid NOT NULL,
    payload_role text NOT NULL CHECK (payload_role IN (
        'filevault.escrow-certificate', 'filevault.escrow', 'filevault.enable'
    )),
    payload_uuid uuid NOT NULL UNIQUE,
    escrow_key_id uuid REFERENCES mdm_filevault_escrow_keys(id) ON DELETE RESTRICT,
    PRIMARY KEY (revision_id, payload_role),
    FOREIGN KEY (revision_id, document_id)
        REFERENCES mdm_profile_document_revisions(id, document_id) ON DELETE RESTRICT,
    CHECK ((payload_role = 'filevault.escrow-certificate') = (escrow_key_id IS NOT NULL))
);

CREATE TABLE mdm_filevault_prk_escrow (
    id uuid PRIMARY KEY,
    device_channel_id varchar(255) NOT NULL REFERENCES mdm_devices(device_channel_id) ON DELETE RESTRICT,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE RESTRICT,
    prk_generation bigint NOT NULL CHECK (prk_generation > 0),
    source text NOT NULL CHECK (source IN ('security_info', 'rotate_result')),
    source_command_id uuid NOT NULL REFERENCES mdm_commands(id) ON DELETE RESTRICT,
    recipient_key_id uuid NOT NULL REFERENCES mdm_filevault_escrow_keys(id) ON DELETE RESTRICT,
    cms_digest bytea NOT NULL CHECK (octet_length(cms_digest) = 32),
    dek_generation integer NOT NULL CHECK (dek_generation = 1),
    aad_version smallint NOT NULL CHECK (aad_version = 1),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) > 0),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16),
    state text NOT NULL CHECK (state IN ('current', 'previous', 'rotation_candidate', 'held')),
    accepted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_confirmed_at timestamptz,
    last_confirmed_command_id uuid REFERENCES mdm_commands(id) ON DELETE RESTRICT,
    last_confirmed_enrolment_id uuid REFERENCES mdm_enrolments(id) ON DELETE RESTRICT,
    UNIQUE (id, device_channel_id),
    UNIQUE (device_channel_id, prk_generation),
    CHECK ((last_confirmed_at IS NULL) = (last_confirmed_command_id IS NULL)),
    CHECK ((last_confirmed_at IS NULL) = (last_confirmed_enrolment_id IS NULL))
);
CREATE UNIQUE INDEX mdm_filevault_prk_escrow_state_idx
    ON mdm_filevault_prk_escrow (device_channel_id, state)
    WHERE state IN ('current', 'previous', 'rotation_candidate');
CREATE INDEX mdm_filevault_prk_escrow_held_idx
    ON mdm_filevault_prk_escrow (device_channel_id) WHERE state = 'held';
CREATE INDEX mdm_filevault_prk_escrow_cms_idx
    ON mdm_filevault_prk_escrow (cms_digest);

CREATE TABLE mdm_filevault_status (
    device_channel_id varchar(255) PRIMARY KEY REFERENCES mdm_devices(device_channel_id) ON DELETE RESTRICT,
    enrolment_id uuid REFERENCES mdm_enrolments(id) ON DELETE RESTRICT,
    state text NOT NULL CHECK (state IN (
        'excluded_by_policy', 'not_targeted', 'profile_pending', 'enablement_deferred',
        'escrow_pending', 'adoption_required', 'no_personal_key', 'escrow_unusable',
        'stale', 'escrowed_verified', 'rotation_pending',
        'rotation_awaiting_confirmation', 'rotation_unknown_outcome'
    )),
    current_escrow_id uuid,
    revealed_since_rotation boolean NOT NULL DEFAULT false,
    anomaly_open boolean NOT NULL DEFAULT false,
    last_rejection_reason text CHECK (last_rejection_reason IN (
        'malformed_cms', 'algorithm_refused', 'unknown_recipient', 'decrypt_failed',
        'device_mismatch', 'cross_device_replay', 'oversize',
        'unbound_rotate_result', 'unexpected_secret_key', 'escrow_capacity_exceeded'
    )),
    last_rejection_at timestamptz,
    retained_after_unenrolment_since timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (current_escrow_id, device_channel_id)
        REFERENCES mdm_filevault_prk_escrow(id, device_channel_id) ON DELETE RESTRICT,
    CHECK ((last_rejection_reason IS NULL) = (last_rejection_at IS NULL))
);

CREATE TABLE mdm_filevault_rotations (
    id uuid PRIMARY KEY,
    device_channel_id varchar(255) NOT NULL REFERENCES mdm_devices(device_channel_id) ON DELETE RESTRICT,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE RESTRICT,
    from_escrow_id uuid REFERENCES mdm_filevault_prk_escrow(id) ON DELETE SET NULL,
    from_prk_generation bigint NOT NULL CHECK (from_prk_generation > 0),
    reply_key_id uuid NOT NULL REFERENCES mdm_filevault_escrow_keys(id) ON DELETE RESTRICT,
    command_id uuid NOT NULL UNIQUE REFERENCES mdm_commands(id) ON DELETE RESTRICT,
    state text NOT NULL CHECK (state IN (
        'queued', 'in_flight', 'awaiting_confirmation', 'completed',
        'failed', 'unknown_outcome'
    )),
    requested_by uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    acknowledged_at timestamptz,
    completed_at timestamptz
);
CREATE UNIQUE INDEX mdm_filevault_one_open_rotation_idx
    ON mdm_filevault_rotations (device_channel_id)
    WHERE state IN ('queued', 'in_flight', 'awaiting_confirmation', 'unknown_outcome');

CREATE TABLE mdm_sealed_command_bodies (
    queue_id uuid PRIMARY KEY REFERENCES mdm_enrolment_queue(id) ON DELETE CASCADE,
    command_id uuid NOT NULL UNIQUE REFERENCES mdm_commands(id) ON DELETE RESTRICT,
    dek_generation integer NOT NULL CHECK (dek_generation = 1),
    aad_version smallint NOT NULL CHECK (aad_version = 1),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) > 0),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- Count literal ASCII byte sequences without decoding untrusted command bytes.
CREATE FUNCTION brewmdm_bytea_occurrences(haystack bytea, needle bytea)
RETURNS integer LANGUAGE plpgsql IMMUTABLE STRICT AS $$
DECLARE
    cursor_at integer := 1;
    found_at integer;
    result integer := 0;
BEGIN
    IF octet_length(needle) = 0 THEN
        RAISE EXCEPTION 'empty byte sequence';
    END IF;
    LOOP
        found_at := position(needle IN substring(haystack FROM cursor_at));
        EXIT WHEN found_at = 0;
        result := result + 1;
        cursor_at := cursor_at + found_at + octet_length(needle) - 1;
    END LOOP;
    RETURN result;
END;
$$;

ALTER TABLE mdm_commands ADD CONSTRAINT mdm_commands_filevault_sealed_body_check CHECK (
    (
        position(convert_to('<key>FileVaultUnlock</key>', 'UTF8') IN raw_payload) = 0
        AND request_type <> 'RotateFileVaultKey'
    ) OR (
        brewmdm_bytea_occurrences(raw_payload, convert_to('<key>FileVaultUnlock</key>', 'UTF8')) = 1
        AND brewmdm_bytea_occurrences(raw_payload, convert_to('<key>FileVaultUnlock</key><dict><key>Password</key><string>BREWMDM-SEALED</string></dict>', 'UTF8')) = 1
        AND brewmdm_bytea_occurrences(raw_payload, convert_to('<dict><key>Password</key><string>BREWMDM-SEALED</string></dict>', 'UTF8')) = 1
        AND brewmdm_bytea_occurrences(raw_payload, convert_to('<key>Password</key>', 'UTF8')) = 1
        AND position(convert_to('PrivateKeyExport', 'UTF8') IN raw_payload) = 0
        AND (request_type <> 'RotateFileVaultKey' OR substring(raw_payload FROM 1 FOR 5) = convert_to('<?xml', 'UTF8'))
    )
) NOT VALID;

ALTER TABLE webauthn_challenges DROP CONSTRAINT webauthn_challenges_purpose_check;
ALTER TABLE webauthn_challenges ADD CONSTRAINT webauthn_challenges_purpose_check
    CHECK (purpose IN ('registration', 'authentication', 'invitation_registration', 'mdm_secret_reveal')) NOT VALID;
CREATE TABLE mdm_filevault_reveal_challenge_bindings (
    challenge_id uuid PRIMARY KEY REFERENCES webauthn_challenges(id) ON DELETE CASCADE,
    session_id uuid NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    device_channel_id varchar(255) NOT NULL REFERENCES mdm_devices(device_channel_id) ON DELETE RESTRICT,
    reason_code text NOT NULL CHECK (reason_code IN (
        'user_locked_out', 'device_recovery', 'security_investigation', 'other'
    )),
    include_previous boolean NOT NULL,
    binding_digest bytea NOT NULL CHECK (octet_length(binding_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

REVOKE ALL ON mdm_filevault_escrow_keys, mdm_profile_document_payloads,
    mdm_filevault_prk_escrow, mdm_filevault_status, mdm_filevault_rotations,
    mdm_sealed_command_bodies, mdm_filevault_reveal_challenge_bindings FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_filevault_escrow_keys TO brewmdm_app;
GRANT UPDATE (state) ON mdm_filevault_escrow_keys TO brewmdm_app;
GRANT SELECT, INSERT ON mdm_profile_document_payloads TO brewmdm_app;
GRANT SELECT, INSERT, DELETE ON mdm_filevault_prk_escrow TO brewmdm_app;
GRANT UPDATE (state, last_confirmed_at, last_confirmed_command_id,
    last_confirmed_enrolment_id) ON mdm_filevault_prk_escrow TO brewmdm_app;
GRANT SELECT, INSERT, DELETE ON mdm_filevault_status TO brewmdm_app;
GRANT UPDATE (enrolment_id, state, current_escrow_id, revealed_since_rotation,
    anomaly_open, last_rejection_reason, last_rejection_at,
    retained_after_unenrolment_since, updated_at) ON mdm_filevault_status TO brewmdm_app;
GRANT SELECT, INSERT ON mdm_filevault_rotations TO brewmdm_app;
GRANT UPDATE (state, acknowledged_at, completed_at) ON mdm_filevault_rotations TO brewmdm_app;
GRANT SELECT, INSERT, DELETE ON mdm_sealed_command_bodies TO brewmdm_app;
GRANT SELECT, INSERT, DELETE ON mdm_filevault_reveal_challenge_bindings TO brewmdm_app;

-- Audit integers are JSON numbers in the signed bigint range. Branching before
-- the cast avoids PostgreSQL evaluating an unsafe cast ahead of a CHECK term.
CREATE FUNCTION brewmdm_filevault_positive_bigint(value jsonb)
RETURNS boolean LANGUAGE plpgsql IMMUTABLE STRICT AS $$
DECLARE
    numeric_text text;
BEGIN
    IF jsonb_typeof(value) <> 'number' THEN
        RETURN false;
    END IF;
    numeric_text := value #>> '{}';
    IF numeric_text !~ '^[1-9][0-9]{0,18}$' THEN
        RETURN false;
    END IF;
    RETURN numeric_text::numeric <= 9223372036854775807;
END;
$$;

ALTER TABLE mdm_profile_route_audit DROP CONSTRAINT mdm_profile_route_audit_event_type_check;
ALTER TABLE mdm_profile_route_audit ADD CONSTRAINT mdm_profile_route_audit_event_type_check
    CHECK (event_type IN (
        'mdm.profile.intent-saved', 'mdm.profile.route-selected',
        'mdm.profile.pppc-saved', 'mdm.profile.filevault-saved',
        'mdm.profile.route-reselected', 'mdm.profile.generation-retired',
        'mdm.profile.declarative-removal'
    )) NOT VALID;
ALTER TABLE mdm_profile_route_audit DROP CONSTRAINT mdm_profile_route_audit_check;
ALTER TABLE mdm_profile_route_audit ADD CONSTRAINT mdm_profile_route_audit_check
    CHECK ((event_type IN (
        'mdm.profile.intent-saved', 'mdm.profile.route-selected',
        'mdm.profile.pppc-saved', 'mdm.profile.filevault-saved'
    )) = (actor_user_id IS NOT NULL)) NOT VALID;

-- Extend, rather than restate, the historical audit predicates. The event
-- vocabulary and shape stay closed even when one of the three prior checks
-- changes in an earlier fragment.
DO $filevault_profile_audit$
DECLARE
    constraint_name text;
    prior_expression text;
    profile_event constant text := $event$event_type = 'mdm.profile.filevault-saved'$event$;
    profile_shape constant text := $shape$(
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object'
        AND data ?& ARRAY['schemaVersion', 'generation', 'route']
        AND data - ARRAY['schemaVersion', 'generation', 'route'] = '{}'::jsonb
        AND data->'schemaVersion' = '1'::jsonb
        AND brewmdm_filevault_positive_bigint(data->'generation')
        AND data->>'route' IN ('imperative', 'declarative')
    ) IS TRUE$shape$;
BEGIN
    FOREACH constraint_name IN ARRAY ARRAY[
        'audit_events_event_type_check', 'audit_events_check',
        'audit_events_actor_subject_check'
    ] LOOP
        SELECT pg_get_expr(conbin, conrelid) INTO STRICT prior_expression
        FROM pg_constraint
        WHERE conrelid = 'audit_events'::regclass
          AND conname = constraint_name AND contype = 'c';
        EXECUTE format('ALTER TABLE audit_events DROP CONSTRAINT %I', constraint_name);
        EXECUTE format(
            'ALTER TABLE audit_events ADD CONSTRAINT %I CHECK (((%s) AND (%s)) OR (NOT (%s) AND (%s))) NOT VALID',
            constraint_name, profile_event, profile_shape,
            profile_event, prior_expression
        );
    END LOOP;
END;
$filevault_profile_audit$;

DO $filevault_audit$
DECLARE
    constraint_name text;
    prior_expression text;
    filevault_events constant text := $events$event_type IN (
        'mdm.filevault.escrow-key-created', 'mdm.filevault.escrow-key-rotated',
        'mdm.filevault.prk-escrowed', 'mdm.filevault.prk-escrow-rejected',
        'mdm.filevault.prk-revealed', 'mdm.filevault.prk-shredded',
        'mdm.filevault.rotation-requested', 'mdm.filevault.rotation-completed',
        'mdm.filevault.rotation-failed', 'mdm.filevault.escrow-anomaly',
        'mdm.filevault.anomaly-resolved', 'mdm.filevault.reveal-burst')$events$;
    -- Escrow-key epochs and burst notices are fleet-scoped; every other
    -- FileVault event identifies the affected device channel.
    filevault_shape constant text := $shape$(
        actor_device_id IS NULL
        AND ((event_type IN ('mdm.filevault.escrow-key-created',
                'mdm.filevault.escrow-key-rotated', 'mdm.filevault.reveal-burst')
                AND subject_id IS NULL)
            OR (event_type NOT IN ('mdm.filevault.escrow-key-created',
                'mdm.filevault.escrow-key-rotated', 'mdm.filevault.reveal-burst')
                AND subject_id IS NOT NULL))
        AND (
            (event_type IN ('mdm.filevault.escrow-key-created',
                'mdm.filevault.escrow-key-rotated', 'mdm.filevault.prk-revealed',
                'mdm.filevault.rotation-requested', 'mdm.filevault.anomaly-resolved')
                AND actor_user_id IS NOT NULL)
            OR (event_type = 'mdm.filevault.prk-shredded')
            OR (event_type NOT IN ('mdm.filevault.escrow-key-created',
                'mdm.filevault.escrow-key-rotated', 'mdm.filevault.prk-revealed',
                'mdm.filevault.rotation-requested', 'mdm.filevault.anomaly-resolved',
                'mdm.filevault.prk-shredded') AND actor_user_id IS NULL)
        )
        AND jsonb_typeof(data) = 'object'
        AND data->'schemaVersion' = '1'::jsonb
        AND CASE event_type
            WHEN 'mdm.filevault.escrow-key-created' THEN
                data ?& ARRAY['schemaVersion', 'epoch']
                AND data - ARRAY['schemaVersion', 'epoch'] = '{}'::jsonb
                AND brewmdm_filevault_positive_bigint(data->'epoch')
            WHEN 'mdm.filevault.escrow-key-rotated' THEN
                data ?& ARRAY['schemaVersion', 'epoch', 'previousEpoch']
                AND data - ARRAY['schemaVersion', 'epoch', 'previousEpoch'] = '{}'::jsonb
                AND brewmdm_filevault_positive_bigint(data->'epoch')
                AND brewmdm_filevault_positive_bigint(data->'previousEpoch')
            WHEN 'mdm.filevault.prk-escrowed' THEN
                data ?& ARRAY['schemaVersion', 'prkGeneration', 'source', 'epoch']
                AND data - ARRAY['schemaVersion', 'prkGeneration', 'source', 'epoch'] = '{}'::jsonb
                AND brewmdm_filevault_positive_bigint(data->'prkGeneration')
                AND brewmdm_filevault_positive_bigint(data->'epoch')
                AND data->>'source' IN ('security_info', 'rotate_result')
            WHEN 'mdm.filevault.prk-escrow-rejected' THEN
                data ?& ARRAY['schemaVersion', 'reason']
                AND data - ARRAY['schemaVersion', 'reason'] = '{}'::jsonb
                AND data->>'reason' IN ('malformed_cms', 'algorithm_refused',
                    'unknown_recipient', 'decrypt_failed', 'device_mismatch',
                    'cross_device_replay', 'oversize', 'unbound_rotate_result',
                    'unexpected_secret_key', 'escrow_capacity_exceeded')
            WHEN 'mdm.filevault.prk-revealed' THEN
                data ?& ARRAY['schemaVersion', 'prkGeneration', 'fallbackGeneration', 'reasonCode']
                AND data - ARRAY['schemaVersion', 'prkGeneration', 'fallbackGeneration', 'reasonCode'] = '{}'::jsonb
                AND brewmdm_filevault_positive_bigint(data->'prkGeneration')
                AND (data->'fallbackGeneration' = 'null'::jsonb
                    OR brewmdm_filevault_positive_bigint(data->'fallbackGeneration'))
                AND data->>'reasonCode' IN ('user_locked_out', 'device_recovery',
                    'security_investigation', 'other')
            WHEN 'mdm.filevault.prk-shredded' THEN
                data ?& ARRAY['schemaVersion', 'prkGeneration', 'reason']
                AND data - ARRAY['schemaVersion', 'prkGeneration', 'reason'] = '{}'::jsonb
                AND brewmdm_filevault_positive_bigint(data->'prkGeneration')
                AND data->>'reason' IN ('confirmed_newer', 'previous_expired',
                    'erase_acknowledged', 'retention_expired', 'anomaly_resolved')
            WHEN 'mdm.filevault.rotation-requested' THEN
                data ?& ARRAY['schemaVersion', 'rotationId', 'fromGeneration']
                AND data - ARRAY['schemaVersion', 'rotationId', 'fromGeneration'] = '{}'::jsonb
                AND jsonb_typeof(data->'rotationId') = 'string'
                AND data->>'rotationId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND brewmdm_filevault_positive_bigint(data->'fromGeneration')
            WHEN 'mdm.filevault.rotation-completed' THEN
                data ?& ARRAY['schemaVersion', 'rotationId', 'fromGeneration', 'toGeneration']
                AND data - ARRAY['schemaVersion', 'rotationId', 'fromGeneration', 'toGeneration'] = '{}'::jsonb
                AND jsonb_typeof(data->'rotationId') = 'string'
                AND data->>'rotationId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND brewmdm_filevault_positive_bigint(data->'fromGeneration')
                AND brewmdm_filevault_positive_bigint(data->'toGeneration')
            WHEN 'mdm.filevault.rotation-failed' THEN
                data ?& ARRAY['schemaVersion', 'rotationId', 'fromGeneration', 'failure']
                AND data - ARRAY['schemaVersion', 'rotationId', 'fromGeneration', 'failure'] = '{}'::jsonb
                AND jsonb_typeof(data->'rotationId') = 'string'
                AND data->>'rotationId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND brewmdm_filevault_positive_bigint(data->'fromGeneration')
                AND data->>'failure' IN ('command_failed', 'result_rejected',
                    'expired', 'enrolment_changed', 'unknown_outcome')
            WHEN 'mdm.filevault.escrow-anomaly' THEN
                data ?& ARRAY['schemaVersion', 'reason']
                AND data - ARRAY['schemaVersion', 'reason'] = '{}'::jsonb
                AND data->>'reason' IN ('cross_device_replay', 'third_prk',
                    'unexpected_secret_key', 'unbound_rotate_result',
                    'reveal_burst', 'decrypt_panic')
            WHEN 'mdm.filevault.anomaly-resolved' THEN
                data ?& ARRAY['schemaVersion', 'anomalyAuditId']
                AND data - ARRAY['schemaVersion', 'anomalyAuditId'] = '{}'::jsonb
                AND jsonb_typeof(data->'anomalyAuditId') = 'string'
                AND data->>'anomalyAuditId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            WHEN 'mdm.filevault.reveal-burst' THEN
                data ?& ARRAY['schemaVersion', 'reason']
                AND data - ARRAY['schemaVersion', 'reason'] = '{}'::jsonb
                AND data->>'reason' = 'reveal_burst'
            ELSE false
        END
    ) IS TRUE$shape$;
BEGIN
    FOREACH constraint_name IN ARRAY ARRAY[
        'audit_events_event_type_check', 'audit_events_check',
        'audit_events_actor_subject_check'
    ] LOOP
        SELECT pg_get_expr(conbin, conrelid) INTO STRICT prior_expression
        FROM pg_constraint
        WHERE conrelid = 'audit_events'::regclass
          AND conname = constraint_name AND contype = 'c';
        EXECUTE format('ALTER TABLE audit_events DROP CONSTRAINT %I', constraint_name);
        EXECUTE format(
            'ALTER TABLE audit_events ADD CONSTRAINT %I CHECK (((%s) AND (%s)) OR (NOT (%s) AND (%s))) NOT VALID',
            constraint_name, filevault_events, filevault_shape,
            filevault_events, prior_expression
        );
    END LOOP;
END;
$filevault_audit$;
