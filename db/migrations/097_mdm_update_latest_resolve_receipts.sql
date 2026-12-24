-- brewmdm-migration: 097
-- from-digest: 2fbc46b4a593f37cd3aba577a1f8e6c255a1f0127162bc7409c1227249f66310
-- to-digest: a925e3ba3479777f4514243916bdcd8d04df24478447197b222803574d1f1788

-- Replay record of one enforce-latest re-resolution. The owner route requires an
-- Idempotency-Key; the first call under a key stores the response it returned,
-- and a repeat of the same request returns that body unchanged instead of
-- resolving again. The digest binds the acting user and the key, the fingerprint
-- binds the request body (its acknowledgements), so a key reused for a different
-- request is a conflict and never a replay. The stored body is the response
-- without its schemaVersion, bounded by responseBytes in
-- api/cohort-limits.v1.json (a PG proof reconciles the two). Receipts are
-- immutable: the application role can read and add them, never change or delete
-- them.
CREATE TABLE mdm_update_latest_resolve_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    actor_user_id uuid NOT NULL REFERENCES users(id),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    response_json bytea NOT NULL CHECK (octet_length(response_json) BETWEEN 1 AND 8388608),
    created_at timestamptz NOT NULL
);
REVOKE ALL ON mdm_update_latest_resolve_receipts FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_update_latest_resolve_receipts TO brewmdm_app;
