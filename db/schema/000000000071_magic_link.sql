CREATE TABLE email_magic_link_tokens (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email_identity_id uuid NOT NULL,
    user_id uuid NOT NULL,
    token_key_version integer NOT NULL CHECK (token_key_version > 0),
    token_digest bytea NOT NULL CHECK (octet_length(token_digest) = 32),
    correlation_key_version integer NOT NULL CHECK (correlation_key_version > 0),
    correlation_digest bytea NOT NULL CHECK (octet_length(correlation_digest) = 32),
    correlation_expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    superseded_at timestamptz,
    FOREIGN KEY (email_identity_id, user_id)
        REFERENCES user_email_identities (id, user_id),
    CHECK (expires_at > created_at),
    CHECK (correlation_expires_at > created_at AND correlation_expires_at <= expires_at),
    CHECK (token_digest <> correlation_digest),
    CHECK (consumed_at IS NULL OR superseded_at IS NULL),
    UNIQUE (token_key_version, token_digest),
    UNIQUE (id, email_identity_id)
);

CREATE UNIQUE INDEX email_magic_link_tokens_one_usable_per_identity_idx
    ON email_magic_link_tokens (email_identity_id)
    WHERE consumed_at IS NULL AND superseded_at IS NULL;

REVOKE ALL ON email_magic_link_tokens FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON email_magic_link_tokens TO brewmdm_app;

CREATE TABLE email_magic_link_deliveries (
    token_id uuid PRIMARY KEY,
    email_identity_id uuid NOT NULL,
    key_version integer NOT NULL CHECK (key_version > 0),
    recipient_nonce bytea NOT NULL CHECK (octet_length(recipient_nonce) = 12),
    recipient_ciphertext bytea NOT NULL CHECK (octet_length(recipient_ciphertext) > 0),
    recipient_tag bytea NOT NULL CHECK (octet_length(recipient_tag) = 16),
    bearer_nonce bytea NOT NULL CHECK (octet_length(bearer_nonce) = 12),
    bearer_ciphertext bytea NOT NULL CHECK (octet_length(bearer_ciphertext) > 0),
    bearer_tag bytea NOT NULL CHECK (octet_length(bearer_tag) = 16),
    correlation_nonce bytea NOT NULL CHECK (octet_length(correlation_nonce) = 12),
    correlation_ciphertext bytea NOT NULL CHECK (octet_length(correlation_ciphertext) > 0),
    correlation_tag bytea NOT NULL CHECK (octet_length(correlation_tag) = 16),
    state text NOT NULL DEFAULT 'queued'
        CHECK (state IN ('queued', 'leased', 'sent', 'failed')),
    attempt_count bigint NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    next_attempt_at timestamptz DEFAULT clock_timestamp(),
    lease_id uuid,
    lease_expires_at timestamptz,
    last_attempt_at timestamptz,
    sent_at timestamptz,
    failed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    FOREIGN KEY (token_id, email_identity_id)
        REFERENCES email_magic_link_tokens (id, email_identity_id)
        ON DELETE CASCADE,
    CHECK (expires_at > created_at),
    CHECK (next_attempt_at IS NULL OR next_attempt_at <= expires_at),
    CHECK (lease_expires_at IS NULL OR (lease_expires_at > last_attempt_at AND lease_expires_at <= expires_at)),
    CHECK ((attempt_count = 0) = (last_attempt_at IS NULL)),
    CHECK (last_attempt_at IS NULL OR last_attempt_at <= expires_at),
    CHECK (sent_at IS NULL OR (sent_at >= last_attempt_at AND sent_at <= expires_at)),
    CHECK (failed_at IS NULL OR failed_at >= last_attempt_at),
    CHECK (
        (state = 'queued'
            AND next_attempt_at IS NOT NULL
            AND lease_id IS NULL AND lease_expires_at IS NULL
            AND sent_at IS NULL AND failed_at IS NULL)
        OR (state = 'leased'
            AND attempt_count > 0 AND last_attempt_at IS NOT NULL
            AND next_attempt_at IS NULL
            AND lease_id IS NOT NULL AND lease_expires_at IS NOT NULL
            AND sent_at IS NULL AND failed_at IS NULL)
        OR (state = 'sent'
            AND attempt_count > 0 AND last_attempt_at IS NOT NULL
            AND next_attempt_at IS NULL
            AND lease_id IS NULL AND lease_expires_at IS NULL
            AND sent_at IS NOT NULL AND failed_at IS NULL)
        OR (state = 'failed'
            AND ((attempt_count = 0 AND last_attempt_at IS NULL)
                OR (attempt_count > 0 AND last_attempt_at IS NOT NULL))
            AND next_attempt_at IS NULL
            AND lease_id IS NULL AND lease_expires_at IS NULL
            AND sent_at IS NULL AND failed_at IS NOT NULL)
    )
);

CREATE INDEX email_magic_link_deliveries_ready_idx
    ON email_magic_link_deliveries (next_attempt_at, token_id)
    WHERE state = 'queued';

CREATE INDEX email_magic_link_deliveries_reclaim_idx
    ON email_magic_link_deliveries (lease_expires_at, token_id)
    WHERE state = 'leased';

CREATE UNIQUE INDEX email_magic_link_deliveries_lease_idx
    ON email_magic_link_deliveries (lease_id)
    WHERE lease_id IS NOT NULL;

REVOKE ALL ON email_magic_link_deliveries FROM PUBLIC;
GRANT INSERT ON email_magic_link_deliveries TO brewmdm_app;
GRANT SELECT (
    token_id, email_identity_id, key_version,
    recipient_nonce, recipient_ciphertext, recipient_tag,
    bearer_nonce, bearer_ciphertext, bearer_tag,
    correlation_nonce, correlation_ciphertext, correlation_tag,
    state, attempt_count, next_attempt_at, lease_id, lease_expires_at,
    last_attempt_at, expires_at
) ON email_magic_link_deliveries TO brewmdm_delivery;
GRANT UPDATE (
    state, attempt_count, next_attempt_at, lease_id, lease_expires_at,
    last_attempt_at, sent_at, failed_at
) ON email_magic_link_deliveries TO brewmdm_delivery;
