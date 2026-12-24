-- A control idempotency key keeps its original response across later pause and
-- resume operations. The receipt commits with the control row and audit event.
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
