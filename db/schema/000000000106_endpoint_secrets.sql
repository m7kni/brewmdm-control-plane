-- Endpoint secret values are immutable ciphertext revisions. Targeting and
-- delivery metadata are deliberately separate so no read or audit surface can
-- accidentally project ciphertext, let alone plaintext.
CREATE TABLE endpoint_secrets (
    id uuid PRIMARY KEY,
    display_name text NOT NULL CHECK (display_name <> ''),
    environment_variable_name text NOT NULL CHECK (environment_variable_name ~ '^[A-Za-z_][A-Za-z0-9_]*$'),
    current_revision_id uuid,
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    rotated_at timestamptz,
    deleted_at timestamptz,
    CHECK (rotated_at IS NULL OR rotated_at >= created_at),
    CHECK (deleted_at IS NULL OR deleted_at >= created_at)
);

CREATE TABLE endpoint_secret_revisions (
    id uuid PRIMARY KEY,
    secret_id uuid NOT NULL REFERENCES endpoint_secrets (id),
    dek_generation integer NOT NULL CHECK (dek_generation = 1),
    aad_version smallint NOT NULL CHECK (aad_version = 1),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) > 0),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    UNIQUE (secret_id, id)
);

ALTER TABLE endpoint_secrets
    ADD CONSTRAINT endpoint_secrets_current_revision_fkey
    FOREIGN KEY (id, current_revision_id)
    REFERENCES endpoint_secret_revisions (secret_id, id)
    DEFERRABLE INITIALLY DEFERRED;

CREATE UNIQUE INDEX endpoint_secrets_live_environment_name_idx
    ON endpoint_secrets (environment_variable_name)
    WHERE deleted_at IS NULL;

CREATE TABLE endpoint_secret_device_targets (
    secret_id uuid NOT NULL REFERENCES endpoint_secrets (id) ON DELETE CASCADE,
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id),
    PRIMARY KEY (secret_id, endpoint_id)
);

CREATE TABLE endpoint_secret_group_targets (
    secret_id uuid NOT NULL REFERENCES endpoint_secrets (id) ON DELETE CASCADE,
    group_id uuid NOT NULL REFERENCES device_groups (id),
    PRIMARY KEY (secret_id, group_id)
);

CREATE TABLE endpoint_secret_deliveries (
    id uuid PRIMARY KEY,
    operation_id uuid NOT NULL,
    delivery_attempt_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    offer_digest bytea NOT NULL CHECK (octet_length(offer_digest) = 32),
    receipt jsonb,
    delivered_at timestamptz NOT NULL,
    accepted_at timestamptz,
    UNIQUE (operation_id, delivery_attempt_id, endpoint_id, offer_digest),
    FOREIGN KEY (delivery_attempt_id, operation_id, endpoint_id, offer_digest)
        REFERENCES operation_delivery_attempts (id, operation_id, endpoint_id, offer_digest),
    CHECK ((receipt IS NULL) = (accepted_at IS NULL))
);

CREATE TABLE endpoint_secret_delivery_bindings (
    delivery_id uuid NOT NULL REFERENCES endpoint_secret_deliveries (id) ON DELETE CASCADE,
    secret_id uuid NOT NULL,
    revision_id uuid NOT NULL,
    environment_variable_name text NOT NULL CHECK (environment_variable_name ~ '^[A-Za-z_][A-Za-z0-9_]*$'),
    PRIMARY KEY (delivery_id, secret_id),
    UNIQUE (delivery_id, environment_variable_name),
    FOREIGN KEY (secret_id, revision_id)
        REFERENCES endpoint_secret_revisions (secret_id, id)
);

-- This append-only lane ledger intentionally contains identifiers and the
-- closed mutation vocabulary only. Values, ciphertext, digests of values,
-- environment names and error text are structurally unrepresentable.
CREATE TABLE endpoint_secret_audit_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    action text NOT NULL CHECK (action IN ('set', 'rotate', 'delete', 'delivery')),
    secret_id uuid NOT NULL REFERENCES endpoint_secrets (id),
    revision_id uuid REFERENCES endpoint_secret_revisions (id),
    delivery_id uuid REFERENCES endpoint_secret_deliveries (id),
    actor_user_id uuid REFERENCES users (id),
    actor_endpoint_id uuid REFERENCES managed_endpoints (id),
    occurred_at timestamptz NOT NULL,
    CHECK (
        (action IN ('set', 'rotate') AND revision_id IS NOT NULL AND delivery_id IS NULL AND actor_user_id IS NOT NULL AND actor_endpoint_id IS NULL)
        OR (action = 'delete' AND revision_id IS NULL AND delivery_id IS NULL AND actor_user_id IS NOT NULL AND actor_endpoint_id IS NULL)
        OR (action = 'delivery' AND revision_id IS NOT NULL AND delivery_id IS NOT NULL AND actor_user_id IS NULL AND actor_endpoint_id IS NOT NULL)
    )
);

CREATE INDEX endpoint_secret_device_targets_endpoint_idx ON endpoint_secret_device_targets (endpoint_id, secret_id);
CREATE INDEX endpoint_secret_group_targets_group_idx ON endpoint_secret_group_targets (group_id, secret_id);
CREATE INDEX endpoint_secret_delivery_attempt_idx ON endpoint_secret_deliveries (delivery_attempt_id, endpoint_id);
CREATE INDEX endpoint_secret_audit_occurred_idx ON endpoint_secret_audit_events (occurred_at, id);

REVOKE ALL ON endpoint_secrets, endpoint_secret_revisions, endpoint_secret_device_targets,
    endpoint_secret_group_targets, endpoint_secret_deliveries, endpoint_secret_delivery_bindings,
    endpoint_secret_audit_events FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON endpoint_secrets, endpoint_secret_deliveries TO brewmdm_app;
GRANT SELECT, INSERT ON endpoint_secret_revisions, endpoint_secret_device_targets,
    endpoint_secret_group_targets, endpoint_secret_delivery_bindings, endpoint_secret_audit_events TO brewmdm_app;
