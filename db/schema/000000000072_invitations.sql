CREATE TABLE invitations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest) = 32),
    invited_role text NOT NULL CHECK (invited_role IN ('owner', 'admin', 'operator', 'auditor')),
    created_by_owner_user_id uuid NOT NULL REFERENCES users (id),
    email_identity_id uuid NOT NULL UNIQUE,
    email_blind_index_version smallint NOT NULL CHECK (email_blind_index_version = 1),
    email_blind_index bytea NOT NULL CHECK (octet_length(email_blind_index) = 32),
    email_nonce bytea NOT NULL CHECK (octet_length(email_nonce) = 12),
    email_ciphertext bytea NOT NULL CHECK (octet_length(email_ciphertext) > 0),
    email_tag bytea NOT NULL CHECK (octet_length(email_tag) = 16),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    consumed_by_user_id uuid REFERENCES users (id),
    CHECK (expires_at > created_at),
    CHECK ((consumed_at IS NULL) = (consumed_by_user_id IS NULL))
);

CREATE INDEX invitations_active_token_idx
    ON invitations (token_digest)
    WHERE consumed_at IS NULL;

CREATE INDEX invitations_active_email_idx
    ON invitations (email_blind_index_version, email_blind_index)
    WHERE consumed_at IS NULL;

CREATE TABLE invitation_creation_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    invitation_id uuid NOT NULL UNIQUE REFERENCES invitations (id),
    created_by_owner_user_id uuid NOT NULL REFERENCES users (id),
    invited_role text NOT NULL CHECK (invited_role IN ('owner', 'admin', 'operator', 'auditor')),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK (expires_at > created_at)
);

CREATE TABLE invitation_acceptance_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    invitation_id uuid NOT NULL UNIQUE REFERENCES invitations (id),
    accepted_user_id uuid NOT NULL UNIQUE REFERENCES users (id),
    accepted_role text NOT NULL CHECK (accepted_role IN ('owner', 'admin', 'operator', 'auditor')),
    accepted_at timestamptz NOT NULL
);

-- Invitation admission is isolated from general authentication quotas. The
-- opaque pre-resolution key can never be joined to a resolved invitation;
-- the post-resolution key binds one invitation to the prospective WebAuthn
-- subject without retaining either bearer presentation.
CREATE TABLE invitation_admission_buckets (
    scope text NOT NULL CHECK (scope IN ('global', 'pre-resolution', 'post-resolution')),
    key_digest bytea NOT NULL CHECK (octet_length(key_digest) = 32),
    invitation_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
    available_tokens bigint NOT NULL CHECK (available_tokens >= 0),
    refilled_at timestamptz NOT NULL,
    cooldown_until timestamptz NOT NULL,
    last_spent_at timestamptz NOT NULL,
    PRIMARY KEY (scope, key_digest, invitation_id),
    CHECK (
        (scope = 'post-resolution' AND invitation_id <> '00000000-0000-0000-0000-000000000000')
        OR (scope <> 'post-resolution' AND invitation_id = '00000000-0000-0000-0000-000000000000')
    )
);

ALTER TABLE webauthn_challenges
    ADD CONSTRAINT webauthn_challenges_invitation_fk
    FOREIGN KEY (invitation_id) REFERENCES invitations (id);

REVOKE ALL ON invitations, invitation_creation_receipts, invitation_acceptance_receipts,
    invitation_admission_buckets FROM PUBLIC;
GRANT SELECT, INSERT ON invitations TO brewmdm_app;
GRANT UPDATE (consumed_at, consumed_by_user_id) ON invitations TO brewmdm_app;
GRANT SELECT, INSERT ON invitation_admission_buckets TO brewmdm_app;
GRANT DELETE ON invitation_admission_buckets TO brewmdm_app;
GRANT UPDATE (available_tokens, refilled_at, cooldown_until, last_spent_at)
    ON invitation_admission_buckets TO brewmdm_app;
GRANT SELECT, INSERT ON invitation_creation_receipts, invitation_acceptance_receipts TO brewmdm_app;
