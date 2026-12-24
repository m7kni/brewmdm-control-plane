-- The final table shapes live in 40_endpoint_device.sql so sqlc's lexical
-- schema pass sees them. This append-only fragment tightens update authority
-- after both tables exist in the natural-number schema so a session's
-- authenticated capability set is immutable. Pre-v1 schema changes require the
-- repository's normal drop-and-recreate deployment; this is not an upgrader.
DO $$
BEGIN
    EXECUTE $statement$
        REVOKE UPDATE ON device_authentication_challenges, device_sessions FROM brewmdm_app
    $statement$;
    EXECUTE $statement$
        GRANT UPDATE (status, consumed_at, challenge_digest, body_digest)
            ON device_authentication_challenges TO brewmdm_app
    $statement$;
    EXECUTE $statement$
        GRANT UPDATE (status, revoked_at, token_digest, last_seen_at, idle_expires_at)
            ON device_sessions TO brewmdm_app
    $statement$;
END $$;
