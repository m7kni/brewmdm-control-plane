-- brewmdm-migration: 039
-- from-digest: 55737daae59eabd2b79a1da8ed09f91e8ece17aa26768655bddda05d923b592b
-- to-digest: ade1f48b77c8e040cad01c6caa344627e6852bf822ea9965aae30dcc9256be84

-- Preserve all prior-valid ADE coordinates and cursors as quarantine. No source
-- is opened and no identity, expiry or ciphertext is inferred by this bridge.
ALTER TABLE mdm_instance_credentials DROP CONSTRAINT mdm_instance_credentials_check1;
ALTER TABLE mdm_instance_credentials ADD COLUMN server_uuid text;
ALTER TABLE mdm_instance_credentials ADD COLUMN server_name text;
ALTER TABLE mdm_instance_credentials ADD CONSTRAINT mdm_instance_credentials_shape CHECK (
    (credential_kind = 'push-certificate' AND push_topic IS NOT NULL AND expires_at IS NOT NULL AND account_hint IS NOT NULL AND ade_cursor IS NULL AND server_uuid IS NULL AND server_name IS NULL)
    OR (credential_kind = 'ade-token' AND push_topic IS NULL AND (
        (expires_at IS NULL AND account_hint IS NULL AND server_uuid IS NULL AND server_name IS NULL)
        OR (secret_reference = 'postgres:mdm-ade-token'
            AND secret_version_locator ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
            AND expires_at IS NOT NULL AND account_hint IS NOT NULL AND server_uuid IS NOT NULL AND server_name IS NOT NULL
            AND octet_length(account_hint) BETWEEN 1 AND 1024
            AND octet_length(server_uuid) BETWEEN 1 AND 255
            AND octet_length(server_name) BETWEEN 1 AND 1024)))
    OR (credential_kind = 'apps-and-books-token' AND push_topic IS NULL AND ade_cursor IS NULL AND expires_at IS NULL AND server_uuid IS NULL AND server_name IS NULL)
);
GRANT UPDATE (server_uuid, server_name) ON mdm_instance_credentials TO brewmdm_app;

CREATE TABLE mdm_ade_token_custody (
    custody_id uuid PRIMARY KEY CHECK (custody_id <> '00000000-0000-0000-0000-000000000000'),
    dek_generation integer NOT NULL CHECK (dek_generation = 1),
    aad_version smallint NOT NULL CHECK (aad_version = 1),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 1 AND 65536),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON mdm_ade_token_custody FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_ade_token_custody TO brewmdm_app;

-- Quarantine can only transition to complete sealed custody under a separately
-- authorized converter. Neither new quarantine nor coordinate-only rewrites nor
-- sealed-to-quarantine downgrades are admitted, even for reserved/UUID locators.
CREATE FUNCTION mdm_ade_credential_transition_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.credential_kind = 'ade-token' AND NEW.expires_at IS NULL THEN
        RAISE EXCEPTION 'ADE legacy credential transition refused';
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.credential_kind = 'ade-token'
       AND NEW.credential_kind <> 'ade-token' THEN
        RAISE EXCEPTION 'ADE credential kind transition refused';
    END IF;
    IF NEW.credential_kind = 'ade-token' AND NOT EXISTS (
        SELECT 1 FROM mdm_ade_token_custody WHERE custody_id::text = NEW.secret_version_locator
    ) THEN
        RAISE EXCEPTION 'ADE custody coordinate unavailable';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER mdm_ade_credential_transition
BEFORE INSERT OR UPDATE ON mdm_instance_credentials
FOR EACH ROW EXECUTE FUNCTION mdm_ade_credential_transition_guard();
