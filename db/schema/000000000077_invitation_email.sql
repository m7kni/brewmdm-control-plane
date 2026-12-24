CREATE TABLE invitation_email_deliveries (
    invitation_id uuid PRIMARY KEY REFERENCES invitations (id) ON DELETE CASCADE,
    key_version integer NOT NULL CHECK (key_version > 0),
    recipient_nonce bytea NOT NULL CHECK (octet_length(recipient_nonce) = 12),
    recipient_ciphertext bytea NOT NULL CHECK (octet_length(recipient_ciphertext) > 0),
    recipient_tag bytea NOT NULL CHECK (octet_length(recipient_tag) = 16),
    presentation_nonce bytea NOT NULL CHECK (octet_length(presentation_nonce) = 12),
    presentation_ciphertext bytea NOT NULL CHECK (octet_length(presentation_ciphertext) > 0),
    presentation_tag bytea NOT NULL CHECK (octet_length(presentation_tag) = 16),
    invited_role text NOT NULL CHECK (invited_role IN ('owner', 'admin', 'operator', 'auditor')),
    state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'leased', 'sent', 'failed')),
    attempt_count bigint NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    last_attempt_at timestamptz,
    sent_at timestamptz,
    failed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    CHECK (expires_at > created_at),
    CHECK (
        (state = 'queued' AND attempt_count = 0 AND last_attempt_at IS NULL AND sent_at IS NULL AND failed_at IS NULL)
        OR (state = 'leased' AND attempt_count = 1 AND last_attempt_at IS NOT NULL AND sent_at IS NULL AND failed_at IS NULL)
        OR (state = 'sent' AND attempt_count = 1 AND last_attempt_at IS NOT NULL AND sent_at IS NOT NULL AND failed_at IS NULL)
        OR (state = 'failed' AND sent_at IS NULL AND failed_at IS NOT NULL
            AND ((attempt_count = 0 AND last_attempt_at IS NULL)
                OR (attempt_count = 1 AND last_attempt_at IS NOT NULL)))
    ),
    CHECK (sent_at IS NULL OR sent_at <= expires_at)
);

REVOKE ALL ON invitation_email_deliveries FROM PUBLIC;
GRANT INSERT ON invitation_email_deliveries TO brewmdm_app;
GRANT SELECT (
    invitation_id, key_version,
    recipient_nonce, recipient_ciphertext, recipient_tag,
    presentation_nonce, presentation_ciphertext, presentation_tag,
    invited_role, state, attempt_count, last_attempt_at, sent_at, failed_at, created_at, expires_at
) ON invitation_email_deliveries TO brewmdm_delivery;
GRANT UPDATE (state, attempt_count, last_attempt_at, sent_at, failed_at)
    ON invitation_email_deliveries TO brewmdm_delivery;

-- Reissue is a database authority transition: inserting a replacement for the
-- same canonical-address blind index expires every prior unconsumed bearer in
-- the same transaction. The application role cannot update expires_at
-- directly, so it cannot extend or selectively revive invitation authority.
CREATE FUNCTION revoke_prior_invitations_on_reissue()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    UPDATE public.invitation_email_deliveries AS delivery
    SET state = 'failed', failed_at = NEW.created_at
    FROM public.invitations AS prior
    WHERE delivery.invitation_id = prior.id
      AND prior.id <> NEW.id
      AND prior.email_blind_index_version = NEW.email_blind_index_version
      AND prior.email_blind_index = NEW.email_blind_index
      AND prior.consumed_at IS NULL
      AND delivery.state = 'queued'
      AND delivery.attempt_count = 0;

    UPDATE public.invitations
    SET expires_at = LEAST(expires_at, NEW.created_at)
    WHERE id <> NEW.id
      AND email_blind_index_version = NEW.email_blind_index_version
      AND email_blind_index = NEW.email_blind_index
      AND consumed_at IS NULL
      AND expires_at > NEW.created_at;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION revoke_prior_invitations_on_reissue() FROM PUBLIC;

CREATE TRIGGER invitations_revoke_prior_on_reissue
AFTER INSERT ON invitations
FOR EACH ROW
EXECUTE FUNCTION revoke_prior_invitations_on_reissue();
