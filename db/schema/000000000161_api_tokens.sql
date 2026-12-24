-- API bearer material is write-only. A token presentation is domain-separated
-- before it reaches token_digest, so it cannot be confused with any other
-- credential that happens to use the same source bytes.
CREATE TABLE api_tokens (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (btrim(name) <> '' AND octet_length(name) <= 128),
    token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest) = 32),
    created_by_user_id uuid NOT NULL REFERENCES users(id),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    last_used_at timestamptz,
    revoked_at timestamptz,
    revoked_by_user_id uuid REFERENCES users(id),
    rate_window_started_at timestamptz,
    rate_window_requests integer NOT NULL DEFAULT 0 CHECK (rate_window_requests >= 0),
    CHECK ((revoked_at IS NULL) = (revoked_by_user_id IS NULL)),
    CHECK ((rate_window_started_at IS NULL) = (rate_window_requests = 0))
);

CREATE TABLE api_token_scopes (
    token_id uuid NOT NULL REFERENCES api_tokens(id) ON DELETE CASCADE,
    scope text NOT NULL CHECK (scope IN ('fleet-config:export', 'fleet-config:plan', 'fleet-config:apply')),
    PRIMARY KEY (token_id, scope)
);

-- Audit records identify the affected token and exact scope set, but never
-- retain a presentation, digest, or an encoding derived from bearer material.
CREATE TABLE api_token_audit_events (
    id uuid PRIMARY KEY,
    operation text NOT NULL CHECK (operation IN ('mint', 'use', 'revoke')),
    actor_kind text NOT NULL CHECK (actor_kind IN ('browser-user', 'api-token')),
    actor_user_id uuid REFERENCES users(id),
    actor_token_id uuid REFERENCES api_tokens(id),
    subject_token_id uuid NOT NULL REFERENCES api_tokens(id),
    scopes text[] NOT NULL CHECK (cardinality(scopes) > 0),
    occurred_at timestamptz NOT NULL,
    CHECK (
        (actor_kind = 'browser-user' AND actor_user_id IS NOT NULL AND actor_token_id IS NULL)
        OR (actor_kind = 'api-token' AND actor_user_id IS NULL AND actor_token_id IS NOT NULL)
    )
);

CREATE INDEX api_tokens_active_digest_idx ON api_tokens (token_digest) WHERE revoked_at IS NULL;
CREATE INDEX api_token_audit_events_subject_occurred_idx ON api_token_audit_events (subject_token_id, occurred_at, id);

REVOKE ALL ON api_tokens, api_token_scopes, api_token_audit_events FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON api_tokens, api_token_scopes TO brewmdm_app;
GRANT SELECT, INSERT ON api_token_audit_events TO brewmdm_app;
