-- An agent credential rotates a token with its issuing Owner's authority. A SCIM
-- credential never does.
ALTER TABLE public.api_token_audit_events
    DROP CONSTRAINT api_token_audit_events_operation_check,
    ADD CONSTRAINT api_token_audit_events_operation_check
    CHECK (operation IN ('mint', 'use', 'revoke') OR (operation = 'rotate' AND actor_kind IN ('browser-user', 'api-token')));

-- Whoever finishes an interrupted Apps and Books registration may replace its
-- token. The table already names exactly one browser session or credential use.
ALTER TABLE public.mdm_apps_books_registration_dispatches
    DROP CONSTRAINT mdm_apps_books_registration_recovered_candidate,
    ADD CONSTRAINT mdm_apps_books_registration_recovered_candidate
    CHECK (recovered_candidate_sha256 IS NULL
        OR (octet_length(recovered_candidate_sha256) = 32 AND candidate_generation > 0 AND operation = 'verify'));
