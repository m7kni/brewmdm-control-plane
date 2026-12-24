-- Durable server-side prepare coordinates and their one-use enrolment effects.
--
-- 905 is numerically after 904 and lexically after the 40, 82 and 900 fragments
-- it references. It intentionally does not depend on 90 or any later lexical
-- fragment: sqlc reads this directory lexically while the schema applier uses
-- numeric fragment order.
CREATE TABLE preauthorized_enrollment_response_signing_keys (
    epoch bigint PRIMARY KEY CHECK (epoch > 0),
    instance_id uuid NOT NULL,
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 65),
    public_key_fingerprint bytea NOT NULL CHECK (octet_length(public_key_fingerprint) = 32),
    wrapping_key_version integer NOT NULL CHECK (wrapping_key_version > 0),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) > 0),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16),
    state text NOT NULL CHECK (state IN ('active', 'retained', 'retired')),
    created_at timestamptz NOT NULL,
    UNIQUE (instance_id, public_key_fingerprint)
);

CREATE TABLE preauthorized_enrollment_prepare_outcomes (
    authorization_id uuid PRIMARY KEY
        REFERENCES preauthorized_enrollment_authorizations (id) ON DELETE RESTRICT,
    instance_id uuid NOT NULL,
    key_fingerprint bytea NOT NULL CHECK (octet_length(key_fingerprint) = 32),
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 65),
    prepare_attempt_nonce bytea NOT NULL CHECK (octet_length(prepare_attempt_nonce) = 32),
    key_material_version smallint NOT NULL CHECK (key_material_version > 0),
    request_equality_mac bytea NOT NULL CHECK (octet_length(request_equality_mac) = 32),
    first_request_equality_mac bytea NOT NULL CHECK (octet_length(first_request_equality_mac) = 32),
    endpoint_update_variant text NOT NULL CHECK (endpoint_update_variant IN ('test', 'production')),
    proposed_name text NOT NULL CHECK (length(proposed_name) > 0),
    prepare_outcome text NOT NULL CHECK (prepare_outcome IN ('binding-committed', 'terminal-without-binding')),
    disposition text NOT NULL CHECK (disposition IN ('replayable', 'terminal-consumed', 'revoked', 'terminal-without-binding')),
    response_signing_epoch bigint NOT NULL REFERENCES preauthorized_enrollment_response_signing_keys (epoch) ON DELETE RESTRICT,
    terminal_reason text CHECK (terminal_reason IN ('revoked', 'expired', 'exhausted')),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CHECK (updated_at >= created_at),
    CHECK (
        (prepare_outcome = 'binding-committed' AND disposition IN ('replayable', 'terminal-consumed', 'revoked') AND terminal_reason IS NULL)
        OR (prepare_outcome = 'terminal-without-binding' AND disposition = 'terminal-without-binding' AND terminal_reason IS NOT NULL)
    ),
    UNIQUE (authorization_id, key_fingerprint, prepare_attempt_nonce)
);

CREATE TABLE preauthorized_enrollment_authorization_uses (
    id uuid PRIMARY KEY,
    authorization_id uuid NOT NULL UNIQUE
        REFERENCES preauthorized_enrollment_prepare_outcomes (authorization_id) ON DELETE RESTRICT,
    claim_id uuid UNIQUE REFERENCES device_enrollment_claims (id) ON DELETE RESTRICT,
    device_id uuid UNIQUE,
    key_id uuid UNIQUE,
    target_group_id uuid NOT NULL REFERENCES device_groups (id) ON DELETE RESTRICT,
    target_group_revision bigint,
    endpoint_id uuid UNIQUE REFERENCES managed_endpoints (id) ON DELETE RESTRICT,
    state text NOT NULL CHECK (state IN ('reserved', 'proof-verified', 'consumed', 'revoked', 'expired', 'exhausted')),
    reserved_at timestamptz NOT NULL,
    key_possession_verified_at timestamptz,
    consumed_at timestamptz,
    terminal_at timestamptz,
    CHECK ((device_id IS NULL) = (key_id IS NULL)),
    CHECK ((target_group_revision IS NULL) = (endpoint_id IS NULL)),
    CHECK (
        (state = 'reserved' AND key_possession_verified_at IS NULL AND consumed_at IS NULL AND terminal_at IS NULL)
        OR (state = 'proof-verified' AND key_possession_verified_at IS NOT NULL AND consumed_at IS NULL AND terminal_at IS NULL)
        OR (state = 'consumed' AND key_possession_verified_at IS NOT NULL AND consumed_at IS NOT NULL AND terminal_at IS NULL)
        OR (state IN ('revoked', 'expired', 'exhausted') AND terminal_at IS NOT NULL)
    ),
    FOREIGN KEY (target_group_id, target_group_revision)
        REFERENCES device_group_revisions (group_id, revision)
);

-- Approval provenance is a closed union. Automatic pre-authorised approval
-- carries the authorization-use identity and never attributes the decision to
-- the Owner who minted the capability.
ALTER TABLE device_enrollment_approvals
    ALTER COLUMN owner_user_id DROP NOT NULL,
    ADD COLUMN approval_source text NOT NULL DEFAULT 'interactive'
        CHECK (approval_source IN ('interactive', 'preauthorized')),
    ADD COLUMN authorization_use_id uuid UNIQUE
        REFERENCES preauthorized_enrollment_authorization_uses (id) ON DELETE RESTRICT,
    ADD CONSTRAINT device_enrollment_approvals_source_check CHECK (
        (approval_source = 'interactive' AND owner_user_id IS NOT NULL AND authorization_use_id IS NULL)
        OR (approval_source = 'preauthorized' AND owner_user_id IS NULL AND authorization_use_id IS NOT NULL)
    );

ALTER TABLE managed_endpoints
    ALTER COLUMN enrollment_approving_owner_user_id DROP NOT NULL,
    ADD COLUMN enrollment_approval_source text NOT NULL DEFAULT 'interactive'
        CHECK (enrollment_approval_source IN ('interactive', 'preauthorized')),
    ADD COLUMN enrollment_authorization_use_id uuid UNIQUE
        REFERENCES preauthorized_enrollment_authorization_uses (id) ON DELETE RESTRICT,
    ADD CONSTRAINT managed_endpoints_enrollment_provenance_union_check CHECK (
        (enrollment_approval_source = 'interactive' AND enrollment_approving_owner_user_id IS NOT NULL AND enrollment_authorization_use_id IS NULL)
        OR (enrollment_approval_source = 'preauthorized' AND enrollment_approving_owner_user_id IS NULL AND enrollment_authorization_use_id IS NOT NULL)
    );

CREATE TABLE preauthorized_enrollment_repair_links (
    id uuid PRIMARY KEY,
    old_authorization_id uuid NOT NULL UNIQUE
        REFERENCES preauthorized_enrollment_prepare_outcomes (authorization_id) ON DELETE RESTRICT,
    successor_authorization_id uuid NOT NULL UNIQUE
        REFERENCES preauthorized_enrollment_authorizations (id) ON DELETE RESTRICT,
    key_fingerprint bytea NOT NULL CHECK (octet_length(key_fingerprint) = 32),
    owner_user_id uuid NOT NULL,
    old_endpoint_id uuid REFERENCES managed_endpoints (id) ON DELETE RESTRICT,
    created_at timestamptz NOT NULL,
    CHECK (old_authorization_id <> successor_authorization_id)
);

-- This is the server's closed durable audit vocabulary for the pre-authorised
-- path. It deliberately has no row for malformed, invalid-signature, lookup-
-- unavailable, or no-common-signer public refusals: those paths must not
-- create a capability, binding, terminal-class, or liveness oracle.
CREATE TABLE preauthorized_enrollment_prepare_audit_events (
    id uuid PRIMARY KEY,
    authorization_id uuid NOT NULL
        REFERENCES preauthorized_enrollment_prepare_outcomes (authorization_id) ON DELETE RESTRICT,
    authorization_use_id uuid REFERENCES preauthorized_enrollment_authorization_uses (id) ON DELETE RESTRICT,
    event_type text NOT NULL CHECK (event_type IN (
        'binding-committed', 'reservation-created', 'key-possession-verified',
        'consumed', 'exhausted', 'expired', 'revoked', 'terminal-without-binding',
        'repair-linked'
    )),
    occurred_at timestamptz NOT NULL,
    CHECK (
        (event_type IN ('binding-committed', 'terminal-without-binding') AND authorization_use_id IS NULL)
        OR (event_type NOT IN ('binding-committed', 'terminal-without-binding') AND authorization_use_id IS NOT NULL)
    )
);

CREATE INDEX preauthorized_enrollment_prepare_outcomes_key_idx
    ON preauthorized_enrollment_prepare_outcomes (key_fingerprint, prepare_attempt_nonce);
CREATE INDEX preauthorized_enrollment_authorization_uses_terminal_idx
    ON preauthorized_enrollment_authorization_uses (state, terminal_at, id)
    WHERE state IN ('revoked', 'expired', 'exhausted');
CREATE INDEX preauthorized_enrollment_prepare_audit_events_authorization_idx
    ON preauthorized_enrollment_prepare_audit_events (authorization_id, occurred_at, id);

REVOKE ALL ON preauthorized_enrollment_response_signing_keys,
    preauthorized_enrollment_prepare_outcomes,
    preauthorized_enrollment_authorization_uses,
    preauthorized_enrollment_repair_links,
    preauthorized_enrollment_prepare_audit_events FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (wrapping_key_version, nonce, ciphertext, tag, state)
    ON preauthorized_enrollment_response_signing_keys TO brewmdm_app;
GRANT SELECT, INSERT ON preauthorized_enrollment_prepare_outcomes,
    preauthorized_enrollment_authorization_uses,
    preauthorized_enrollment_repair_links,
    preauthorized_enrollment_prepare_audit_events TO brewmdm_app;
GRANT UPDATE (disposition, terminal_reason, updated_at)
    ON preauthorized_enrollment_prepare_outcomes TO brewmdm_app;
GRANT UPDATE (claim_id, device_id, key_id, target_group_revision, endpoint_id, state,
    key_possession_verified_at, consumed_at, terminal_at)
    ON preauthorized_enrollment_authorization_uses TO brewmdm_app;
