ALTER TABLE managed_endpoints
    ADD COLUMN last_seen_at timestamptz,
    ADD COLUMN retired_at timestamptz,
    ADD COLUMN retired_by_owner_user_id uuid;

UPDATE managed_endpoints SET last_seen_at = created_at;

ALTER TABLE managed_endpoints
    ALTER COLUMN last_seen_at SET NOT NULL,
    ALTER COLUMN last_seen_at SET DEFAULT clock_timestamp(),
    ADD CONSTRAINT managed_endpoints_retirement_consistent CHECK (
        (retired_at IS NULL AND retired_by_owner_user_id IS NULL)
        OR (
            retired_at IS NOT NULL
            AND retired_by_owner_user_id IS NOT NULL
            AND status = 'revoked'
            AND revoked_at = retired_at
        )
    );

CREATE TABLE endpoint_liveness_runtime_policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision bigint NOT NULL CHECK (revision > 0),
    stale_after interval NOT NULL CHECK (stale_after > interval '0 seconds'),
    cursor_signing_key bytea NOT NULL DEFAULT decode(
        replace(gen_random_uuid()::text, '-', '') || replace(gen_random_uuid()::text, '-', ''),
        'hex'
    )
        CHECK (octet_length(cursor_signing_key) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

INSERT INTO endpoint_liveness_runtime_policy (singleton, revision, stale_after)
VALUES (true, 1, interval '7 days');

CREATE TABLE endpoint_retirement_receipts (
    id uuid PRIMARY KEY,
    idempotency_digest bytea NOT NULL UNIQUE CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    owner_user_id uuid NOT NULL,
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    created_at timestamptz NOT NULL
);

CREATE TABLE endpoint_retirement_receipt_members (
    receipt_id uuid NOT NULL REFERENCES endpoint_retirement_receipts (id) ON DELETE CASCADE,
    ordinal integer NOT NULL CHECK (ordinal >= 0),
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id),
    key_id uuid NOT NULL,
    generation integer NOT NULL CHECK (generation > 0),
    authority_version bigint NOT NULL CHECK (authority_version > 0),
    retired_at timestamptz NOT NULL,
    PRIMARY KEY (receipt_id, endpoint_id),
    UNIQUE (receipt_id, ordinal),
    UNIQUE (endpoint_id),
    FOREIGN KEY (endpoint_id, key_id) REFERENCES device_keys (device_id, id)
);

CREATE INDEX managed_endpoints_active_last_seen_idx
    ON managed_endpoints (last_seen_at, id)
    WHERE status = 'active';

REVOKE ALL ON endpoint_liveness_runtime_policy, endpoint_retirement_receipts, endpoint_retirement_receipt_members FROM PUBLIC;
GRANT SELECT ON endpoint_liveness_runtime_policy TO brewmdm_app;
GRANT SELECT, INSERT ON endpoint_retirement_receipts, endpoint_retirement_receipt_members TO brewmdm_app;
GRANT UPDATE (last_seen_at, status, revoked_at, retired_at, retired_by_owner_user_id)
    ON managed_endpoints TO brewmdm_app;
