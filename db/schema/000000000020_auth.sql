CREATE TABLE users (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    role text NOT NULL CHECK (role IN ('owner', 'admin', 'operator', 'auditor')),
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'disabled')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
	disabled_at timestamptz
);

CREATE TABLE user_credentials (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES users (id),
    credential_kind text NOT NULL DEFAULT 'passkey' CHECK (credential_kind IN ('passkey', 'development')),
    credential_id bytea NOT NULL UNIQUE CHECK (octet_length(credential_id) > 0),
    public_key bytea,
    native_owner boolean NOT NULL DEFAULT false,
    transports text[] NOT NULL DEFAULT ARRAY[]::text[],
    authenticator_attachment text,
    backup_eligible boolean NOT NULL DEFAULT false,
    backup_state boolean NOT NULL DEFAULT false,
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'disabled')),
    sign_count bigint NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
	clone_warning boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    disabled_at timestamptz,
	CHECK (NOT backup_state OR backup_eligible),
	CHECK (
		(credential_kind = 'passkey' AND public_key IS NOT NULL AND octet_length(public_key) > 0)
		OR (
			credential_kind = 'development'
			AND octet_length(credential_id) = 32
			AND public_key IS NULL
			AND native_owner
			AND transports = ARRAY[]::text[]
			AND authenticator_attachment IS NULL
			AND NOT backup_eligible
			AND NOT backup_state
			AND sign_count = 0
			AND NOT clone_warning
		)
	),
	UNIQUE (id, user_id)
);

CREATE INDEX user_credentials_usable_owner_idx
    ON user_credentials (user_id)
    WHERE native_owner AND state = 'active';

CREATE UNIQUE INDEX user_credentials_single_development_idx
    ON user_credentials ((credential_kind))
    WHERE credential_kind = 'development';

CREATE TABLE recovery_code_sets (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz
);

CREATE TABLE recovery_codes (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    recovery_set_id uuid NOT NULL REFERENCES recovery_code_sets (id),
    digest bytea NOT NULL UNIQUE CHECK (octet_length(digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    consumed_at timestamptz,
    revoked_at timestamptz
);

CREATE TABLE sessions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES users (id),
    scope text NOT NULL CHECK (scope IN ('general', 'recovery')),
    fresh_credential_id uuid,
    -- Enrollment step-up provenance is a closed exclusive union: an exact
    -- credential, an exact OIDC identity, or neither (explicitly ineligible).
    -- The OIDC identity table is defined later in the whole-schema apply. Its
    -- schema fragment adds the composite identity/user foreign key after both
    -- tables exist; transaction-bound authorization still revalidates active
    -- identity and connection state under lock.
    oidc_identity_id uuid,
    token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest) = 32),
    csrf_digest bytea NOT NULL UNIQUE CHECK (octet_length(csrf_digest) = 32),
    fresh_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    idle_expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    CHECK (idle_expires_at <= absolute_expires_at),
    CHECK (token_digest <> csrf_digest),
    CHECK (scope = 'general' OR (fresh_credential_id IS NULL AND oidc_identity_id IS NULL)),
    CHECK (num_nonnulls(fresh_credential_id, oidc_identity_id) <= 1),
    FOREIGN KEY (fresh_credential_id, user_id) REFERENCES user_credentials (id, user_id)
);

CREATE TABLE credential_revocation_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    actor_user_id uuid NOT NULL REFERENCES users (id),
    credential_id uuid NOT NULL REFERENCES user_credentials (id),
    disabled_at timestamptz NOT NULL
);

CREATE TABLE webauthn_challenges (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    purpose text NOT NULL CHECK (purpose IN ('registration', 'authentication', 'invitation_registration')),
    user_id uuid REFERENCES users (id),
    subject_user_id uuid,
    invitation_id uuid,
    challenge_digest bytea NOT NULL CHECK (octet_length(challenge_digest) = 32),
    relying_party_id text NOT NULL CHECK (length(relying_party_id) > 0),
    relying_party_origin text NOT NULL CHECK (length(relying_party_origin) > 0),
    user_handle bytea,
    allowed_credential_ids bytea[] NOT NULL DEFAULT ARRAY[]::bytea[],
    user_verification text NOT NULL CHECK (user_verification = 'required'),
    session_data jsonb NOT NULL CHECK (
        jsonb_typeof(session_data) = 'object'
        AND (session_data->>'challenge' IS NULL OR session_data->>'challenge' = '')
    ),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((purpose = 'invitation_registration') = (invitation_id IS NOT NULL)),
    CHECK (purpose <> 'invitation_registration' OR (subject_user_id IS NOT NULL AND user_id IS NULL))
);

CREATE INDEX webauthn_challenges_active_idx
    ON webauthn_challenges (id)
    WHERE consumed_at IS NULL;

CREATE TABLE instance_bootstrap (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    token_digest bytea NOT NULL CHECK (octet_length(token_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    consumed_at timestamptz,
    consumed_by_user_id uuid REFERENCES users (id)
);

CREATE TABLE user_email_identities (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES users (id),
    blind_index_version smallint NOT NULL CHECK (blind_index_version = 1),
    blind_index bytea NOT NULL CHECK (octet_length(blind_index) = 32),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) > 0),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16),
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'disabled')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
	disabled_at timestamptz,
	UNIQUE (blind_index_version, blind_index),
	UNIQUE (id, user_id)
);

REVOKE ALL ON users, user_credentials, recovery_code_sets, recovery_codes, sessions, credential_revocation_receipts, webauthn_challenges, instance_bootstrap, user_email_identities FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON users, user_credentials, recovery_code_sets, recovery_codes, sessions, webauthn_challenges, instance_bootstrap, user_email_identities TO brewmdm_app;
GRANT SELECT, INSERT ON credential_revocation_receipts TO brewmdm_app;
