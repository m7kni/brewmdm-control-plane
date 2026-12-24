-- Email destinations keep their recipient sealed with the same custody
-- boundary as outbound URLs. A notification read projection never includes it.
ALTER TABLE notification_sinks
    ADD COLUMN email_recipient_revision_id uuid UNIQUE,
    ADD COLUMN email_recipient_dek_generation integer CHECK (email_recipient_dek_generation = 1),
    ADD COLUMN email_recipient_aad_version smallint CHECK (email_recipient_aad_version = 1),
    ADD COLUMN email_recipient_nonce bytea CHECK (email_recipient_nonce IS NULL OR octet_length(email_recipient_nonce) = 12),
    ADD COLUMN email_recipient_ciphertext bytea CHECK (email_recipient_ciphertext IS NULL OR octet_length(email_recipient_ciphertext) > 0),
    ADD COLUMN email_recipient_tag bytea CHECK (email_recipient_tag IS NULL OR octet_length(email_recipient_tag) = 16);

ALTER TABLE notification_sinks DROP CONSTRAINT IF EXISTS notification_sinks_check;
ALTER TABLE notification_sinks DROP CONSTRAINT IF EXISTS notification_sinks_check1;
ALTER TABLE notification_sinks ADD CONSTRAINT notification_sinks_destination_check CHECK (
    (kind = 'email' AND host IS NULL AND endpoint_url_revision_id IS NULL AND endpoint_url_dek_generation IS NULL AND endpoint_url_aad_version IS NULL AND endpoint_url_nonce IS NULL AND endpoint_url_ciphertext IS NULL AND endpoint_url_tag IS NULL AND email_recipient_revision_id IS NOT NULL AND email_recipient_dek_generation IS NOT NULL AND email_recipient_aad_version IS NOT NULL AND email_recipient_nonce IS NOT NULL AND email_recipient_ciphertext IS NOT NULL AND email_recipient_tag IS NOT NULL)
    OR
    (kind IN ('slack', 'webhook') AND host IS NOT NULL AND endpoint_url_revision_id IS NOT NULL AND endpoint_url_dek_generation IS NOT NULL AND endpoint_url_aad_version IS NOT NULL AND endpoint_url_nonce IS NOT NULL AND endpoint_url_ciphertext IS NOT NULL AND endpoint_url_tag IS NOT NULL AND email_recipient_revision_id IS NULL AND email_recipient_dek_generation IS NULL AND email_recipient_aad_version IS NULL AND email_recipient_nonce IS NULL AND email_recipient_ciphertext IS NULL AND email_recipient_tag IS NULL)
);

ALTER TABLE notification_sinks ADD CONSTRAINT notification_sinks_signing_key_check CHECK (
    (kind = 'webhook' AND signing_key_revision_id IS NOT NULL AND signing_key_dek_generation IS NOT NULL AND signing_key_aad_version IS NOT NULL AND signing_key_nonce IS NOT NULL AND signing_key_ciphertext IS NOT NULL AND signing_key_tag IS NOT NULL)
    OR
    (kind <> 'webhook' AND signing_key_revision_id IS NULL AND signing_key_dek_generation IS NULL AND signing_key_aad_version IS NULL AND signing_key_nonce IS NULL AND signing_key_ciphertext IS NULL AND signing_key_tag IS NULL)
);

INSERT INTO notification_event_catalogue (event_type, display_name) VALUES
    ('endpoint.authentication-anomaly', 'Endpoint authentication anomaly'),
    ('operation.dead-lettered', 'Operation dead-lettered')
ON CONFLICT (event_type) DO NOTHING;
