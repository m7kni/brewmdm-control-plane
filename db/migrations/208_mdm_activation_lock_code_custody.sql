-- brewmdm-migration: 208
-- from-digest: 223cfa607747f2a3e2e8026d153213ceb0bfb09fbf3d261160fc50d516ebb47c
-- to-digest: 469bfb8741f71924f922ca0cf7b0bb685ff8d1e44de04675a09f4de57873f012

-- Separate sealed custody. Do not backfill from, replace, or expose either
-- source through the legacy device-code escrow or its reserved reveal selector.
-- An envelope authenticates its source, record ID and immutable binding.
CREATE TABLE mdm_activation_lock_device_codes (
    id uuid PRIMARY KEY,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE RESTRICT,
    authentication_generation uuid NOT NULL,
    source_command_id uuid NOT NULL REFERENCES mdm_commands(id) ON DELETE RESTRICT,
    dek_generation integer NOT NULL CHECK (dek_generation = 1),
    aad_version smallint NOT NULL CHECK (aad_version = 1),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 1 AND 1024),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16),
    sealed_at timestamptz NOT NULL CHECK (isfinite(sealed_at)),
    UNIQUE (enrolment_id, source_command_id)
);

-- The first slice parks an existing channel binding if its inputs change.
-- A new generation must not silently create another server code for that
-- channel after Apple might already have enabled Activation Lock.
CREATE TABLE mdm_activation_lock_server_codes (
    id uuid PRIMARY KEY,
    device_channel_id varchar(255) NOT NULL UNIQUE REFERENCES mdm_devices(device_channel_id) ON DELETE RESTRICT,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE RESTRICT,
    authentication_generation uuid NOT NULL,
    product_family text NOT NULL CHECK (product_family IN ('iPhone', 'iPad')),
    ade_server_id text COLLATE "C" NOT NULL CHECK (ade_server_id <> ''),
    ade_credential_version uuid NOT NULL REFERENCES mdm_ade_token_custody(custody_id) ON DELETE RESTRICT,
    serial_number varchar(127) COLLATE "C" NOT NULL CHECK (serial_number <> ''),
    org_device_id varchar(256) COLLATE "C" NOT NULL CHECK (org_device_id <> ''),
    listing_generation bigint NOT NULL CHECK (listing_generation > 0),
    linkage_generation bigint NOT NULL CHECK (linkage_generation > 0),
    -- Historical coordinates, not FKs to revocable users or sessions. The
    -- authority digest covers canonical non-secret Owner authority only.
    owner_user_id uuid NOT NULL,
    owner_session_id uuid NOT NULL,
    owner_authority_sha256 bytea NOT NULL CHECK (octet_length(owner_authority_sha256) = 32),
    dek_generation integer NOT NULL CHECK (dek_generation = 1),
    aad_version smallint NOT NULL CHECK (aad_version = 1),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 1 AND 1024),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16),
    sealed_at timestamptz NOT NULL CHECK (isfinite(sealed_at))
);

-- Commit the envelope and the first admission before any provider effect.
-- A NULL outcome is unresolved, not retryable. Only a durable unknown may
-- have a successor, and only on the same envelope/binding with a new consumed
-- confirmation. The caller must establish that no earlier call is in flight,
-- and must independently revalidate current authority, ADE and eligibility.
CREATE TABLE mdm_activation_lock_server_attempts (
    confirmation_id uuid PRIMARY KEY,
    server_code_id uuid NOT NULL REFERENCES mdm_activation_lock_server_codes(id) ON DELETE RESTRICT,
    previous_confirmation_id uuid CHECK (previous_confirmation_id <> confirmation_id),
    previous_outcome text GENERATED ALWAYS AS ('unknown'::text) STORED,
    admitted_at timestamptz NOT NULL CHECK (isfinite(admitted_at)),
    outcome text CHECK (outcome IN ('unknown', 'enabled', 'refused')),
    settled_at timestamptz,
    CHECK ((outcome IS NULL) = (settled_at IS NULL)),
    CHECK (settled_at IS NULL OR (isfinite(settled_at) AND settled_at >= admitted_at)),
    UNIQUE (server_code_id, confirmation_id, outcome),
    UNIQUE NULLS NOT DISTINCT (server_code_id, previous_confirmation_id),
    FOREIGN KEY (server_code_id, previous_confirmation_id, previous_outcome)
        REFERENCES mdm_activation_lock_server_attempts (server_code_id, confirmation_id, outcome) ON DELETE RESTRICT
);

CREATE FUNCTION mdm_activation_lock_code_history_immutable() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'Activation Lock code history is immutable' USING ERRCODE = '23514';
END;
$$;

CREATE FUNCTION mdm_activation_lock_attempt_settle_once() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.outcome IS NOT NULL THEN
            RAISE EXCEPTION 'Activation Lock admission must start unresolved' USING ERRCODE = '23514';
        END IF;
    ELSIF OLD.outcome IS NOT NULL OR NEW.outcome IS NULL OR
        ROW(NEW.confirmation_id, NEW.server_code_id, NEW.previous_confirmation_id, NEW.admitted_at)
        IS DISTINCT FROM
        ROW(OLD.confirmation_id, OLD.server_code_id, OLD.previous_confirmation_id, OLD.admitted_at) THEN
        RAISE EXCEPTION 'Activation Lock admission may only be settled once' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER mdm_activation_lock_device_codes_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON mdm_activation_lock_device_codes
    FOR EACH STATEMENT EXECUTE FUNCTION mdm_activation_lock_code_history_immutable();
CREATE TRIGGER mdm_activation_lock_server_codes_immutable
    BEFORE UPDATE OR DELETE OR TRUNCATE ON mdm_activation_lock_server_codes
    FOR EACH STATEMENT EXECUTE FUNCTION mdm_activation_lock_code_history_immutable();
CREATE TRIGGER mdm_activation_lock_server_attempts_keep_history
    BEFORE DELETE OR TRUNCATE ON mdm_activation_lock_server_attempts
    FOR EACH STATEMENT EXECUTE FUNCTION mdm_activation_lock_code_history_immutable();
CREATE TRIGGER mdm_activation_lock_server_attempts_settle_once
    BEFORE INSERT OR UPDATE ON mdm_activation_lock_server_attempts
    FOR EACH ROW EXECUTE FUNCTION mdm_activation_lock_attempt_settle_once();

-- No serving access in this slice. Future dispatch needs a scoped admission
-- and exact open under that admission, not application-wide table reads.
REVOKE ALL ON mdm_activation_lock_device_codes, mdm_activation_lock_server_codes,
    mdm_activation_lock_server_attempts FROM PUBLIC, brewmdm_app;
REVOKE ALL ON FUNCTION mdm_activation_lock_code_history_immutable(),
    mdm_activation_lock_attempt_settle_once() FROM PUBLIC, brewmdm_app;
