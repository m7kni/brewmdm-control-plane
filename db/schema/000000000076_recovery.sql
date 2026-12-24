CREATE TABLE owner_recovery_addresses (
    owner_user_id uuid PRIMARY KEY REFERENCES users (id),
    email_identity_id uuid NOT NULL,
    registered_at timestamptz NOT NULL,
    changed_at timestamptz NOT NULL,
    FOREIGN KEY (email_identity_id, owner_user_id)
        REFERENCES user_email_identities (id, user_id),
    CHECK (changed_at >= registered_at)
);

CREATE TABLE authenticator_loss_recovery_tokens (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_user_id uuid NOT NULL REFERENCES users (id),
    email_identity_id uuid NOT NULL,
    token_key_version integer NOT NULL CHECK (token_key_version > 0),
    token_digest bytea NOT NULL CHECK (octet_length(token_digest) = 32),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    superseded_at timestamptz,
    FOREIGN KEY (email_identity_id, owner_user_id)
        REFERENCES user_email_identities (id, user_id),
    CHECK (expires_at > created_at),
    CHECK (consumed_at IS NULL OR superseded_at IS NULL),
    UNIQUE (token_key_version, token_digest),
    UNIQUE (id, email_identity_id)
);

CREATE INDEX authenticator_loss_recovery_tokens_owner_usable_idx
    ON authenticator_loss_recovery_tokens (owner_user_id, expires_at)
    WHERE consumed_at IS NULL AND superseded_at IS NULL;

REVOKE ALL ON owner_recovery_addresses, authenticator_loss_recovery_tokens FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON owner_recovery_addresses, authenticator_loss_recovery_tokens TO brewmdm_app;

-- Recovery mail is a one-attempt encrypted outbox. A crash or ambiguous
-- provider outcome leaves the row leased for operator reconciliation instead
-- of risking a duplicate reset message.
CREATE TABLE authenticator_loss_recovery_deliveries (
    token_id uuid PRIMARY KEY,
    email_identity_id uuid NOT NULL,
    key_version integer NOT NULL CHECK (key_version > 0),
    recipient_nonce bytea NOT NULL CHECK (octet_length(recipient_nonce) = 12),
    recipient_ciphertext bytea NOT NULL CHECK (octet_length(recipient_ciphertext) > 0),
    recipient_tag bytea NOT NULL CHECK (octet_length(recipient_tag) = 16),
    token_nonce bytea NOT NULL CHECK (octet_length(token_nonce) = 12),
    token_ciphertext bytea NOT NULL CHECK (octet_length(token_ciphertext) > 0),
    token_tag bytea NOT NULL CHECK (octet_length(token_tag) = 16),
    state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'leased', 'sent', 'failed')),
    attempt_count bigint NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    last_attempt_at timestamptz,
    expires_at timestamptz NOT NULL,
    sent_at timestamptz,
    failed_at timestamptz,
    FOREIGN KEY (token_id, email_identity_id)
        REFERENCES authenticator_loss_recovery_tokens (id, email_identity_id)
        ON DELETE CASCADE,
    CHECK (
        (state = 'queued' AND attempt_count = 0 AND last_attempt_at IS NULL AND sent_at IS NULL AND failed_at IS NULL)
        OR (state = 'leased' AND attempt_count = 1 AND last_attempt_at IS NOT NULL AND sent_at IS NULL AND failed_at IS NULL)
        OR (state = 'sent' AND attempt_count = 1 AND last_attempt_at IS NOT NULL AND sent_at IS NOT NULL AND failed_at IS NULL)
        OR (state = 'failed' AND sent_at IS NULL AND failed_at IS NOT NULL
            AND ((attempt_count = 0 AND last_attempt_at IS NULL)
                OR (attempt_count = 1 AND last_attempt_at IS NOT NULL)))
    )
);

CREATE INDEX authenticator_loss_recovery_deliveries_ready_idx
    ON authenticator_loss_recovery_deliveries (state, expires_at, token_id)
    WHERE state = 'queued';

REVOKE ALL ON authenticator_loss_recovery_deliveries FROM PUBLIC;
GRANT INSERT ON authenticator_loss_recovery_deliveries TO brewmdm_app;
GRANT SELECT (
    token_id, email_identity_id, key_version,
    recipient_nonce, recipient_ciphertext, recipient_tag,
    token_nonce, token_ciphertext, token_tag,
    state, attempt_count, last_attempt_at, expires_at
) ON authenticator_loss_recovery_deliveries TO brewmdm_delivery;
GRANT UPDATE (state, attempt_count, last_attempt_at, sent_at, failed_at)
    ON authenticator_loss_recovery_deliveries TO brewmdm_delivery;
