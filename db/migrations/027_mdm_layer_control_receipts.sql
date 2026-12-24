-- brewmdm-migration: 027
-- from-digest: 4213ac1e084ec15da8fbfb04bd205e4d570b015b18269840fa8a5be16aec88ce
-- to-digest: f4529d4296d309c5d1dcf39089c103d171d8b9f8373c37e946cd0402d75ca427
-- Bind each composer pause/resume idempotency key to its first committed result.
CREATE TABLE mdm_layer_control_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    actor_user_id uuid NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    actor_session_id uuid NOT NULL,
    paused boolean NOT NULL,
    reason text CHECK (reason IS NULL OR length(reason) BETWEEN 1 AND 512),
    changed_at timestamptz,
    CHECK (NOT paused OR reason IS NOT NULL)
);
REVOKE ALL ON mdm_layer_control_receipts FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_layer_control_receipts TO brewmdm_app;
