-- Semantic admission budgets are deliberately split so a pre-resolution
-- rejection can never create a row tied to a resolved identity.
CREATE TABLE admission_global_quota_buckets (
    bucket_name text PRIMARY KEY CHECK (bucket_name IN (
        'tenant-email-login-request-global',
        'tenant-email-confirm',
        'oidc-authorization-start-global',
        'authenticator-loss-recovery-request-global',
        'authenticator-loss-recovery-consume-global'
    )),
    available_tokens bigint NOT NULL CHECK (available_tokens >= 0),
    refilled_at timestamptz NOT NULL,
    cooldown_until timestamptz NOT NULL
);

CREATE TABLE admission_resolved_identity_quota_buckets (
    bucket_name text NOT NULL CHECK (bucket_name IN (
        'tenant-email-login-identity',
        'catalogue-request-local-user',
        'authenticator-loss-recovery-request-address'
    )),
    identity_class text NOT NULL CHECK (identity_class IN (
        'active-email-identity',
        'pending-invitation',
        'authenticated-device-local-user',
        'opaque-recovery-address'
    )),
    identity_id uuid NOT NULL,
    available_tokens bigint NOT NULL CHECK (available_tokens >= 0),
    refilled_at timestamptz NOT NULL,
    cooldown_until timestamptz NOT NULL,
    PRIMARY KEY (bucket_name, identity_class, identity_id)
);

REVOKE ALL ON admission_global_quota_buckets, admission_resolved_identity_quota_buckets FROM PUBLIC;
GRANT SELECT, INSERT ON admission_global_quota_buckets, admission_resolved_identity_quota_buckets TO brewmdm_app;
GRANT DELETE ON admission_resolved_identity_quota_buckets TO brewmdm_app;
GRANT UPDATE (available_tokens, refilled_at, cooldown_until)
    ON admission_global_quota_buckets, admission_resolved_identity_quota_buckets TO brewmdm_app;

-- Quota pruning owns its own opaque, durable scan position. It intentionally
-- never refers to an identity row: a bucket may outlive an invitation or an
-- identity, and maintenance must be able to remove that semantically empty
-- state without turning the cursor into an authority reference.
CREATE TABLE quota_maintenance_cursors (
    maintenance_class text PRIMARY KEY CHECK (maintenance_class = 'resolved-identity-pruning'),
    bucket_name text,
    identity_class text,
    identity_id uuid,
    CHECK (
        (bucket_name IS NULL AND identity_class IS NULL AND identity_id IS NULL)
        OR (
            (
                (bucket_name = 'tenant-email-login-identity'
                    AND identity_class IN ('active-email-identity', 'pending-invitation'))
				OR (bucket_name = 'catalogue-request-local-user'
					AND identity_class = 'authenticated-device-local-user')
                OR (bucket_name = 'authenticator-loss-recovery-request-address'
                    AND identity_class = 'opaque-recovery-address')
            )
            AND identity_id IS NOT NULL
        )
    )
);

-- A scheduler run is retry-safe only when the domain can prove that the exact
-- run already committed its cursor advance and pruning effects. No raw identity
-- material is retained in this receipt.
CREATE TABLE quota_maintenance_receipts (
    run_id uuid PRIMARY KEY,
    maintenance_class text NOT NULL CHECK (maintenance_class = 'resolved-identity-pruning'),
    affected_count bigint NOT NULL CHECK (affected_count >= 0),
    completed_at timestamptz NOT NULL
);

REVOKE ALL ON quota_maintenance_cursors, quota_maintenance_receipts FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON quota_maintenance_cursors TO brewmdm_app;
GRANT SELECT, INSERT ON quota_maintenance_receipts TO brewmdm_app;

-- Email send budgets are durable, account-scoped state. Address buckets carry
-- only a caller-supplied opaque keyed digest; canonical addresses and their
-- blind-indexing keys never enter this relation.
CREATE TABLE account_email_send_quota_bucket (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    window_started_at timestamptz NOT NULL,
    sent_count bigint NOT NULL CHECK (sent_count >= 0)
);

CREATE TABLE address_email_send_quota_buckets (
    address_digest bytea PRIMARY KEY CHECK (octet_length(address_digest) > 0),
    window_started_at timestamptz NOT NULL,
    sent_count bigint NOT NULL CHECK (sent_count >= 0)
);

REVOKE ALL ON account_email_send_quota_bucket, address_email_send_quota_buckets FROM PUBLIC;
GRANT SELECT, INSERT ON account_email_send_quota_bucket, address_email_send_quota_buckets TO brewmdm_app;
GRANT UPDATE (window_started_at, sent_count) ON account_email_send_quota_bucket, address_email_send_quota_buckets TO brewmdm_app;
-- The isolated delivery worker records its send admission in the same short
-- transaction before the external transport side effect. It receives no
-- identity, queue, or general application authority through these grants.
GRANT SELECT, INSERT ON account_email_send_quota_bucket, address_email_send_quota_buckets TO brewmdm_delivery;
GRANT UPDATE (window_started_at, sent_count) ON account_email_send_quota_bucket, address_email_send_quota_buckets TO brewmdm_delivery;
