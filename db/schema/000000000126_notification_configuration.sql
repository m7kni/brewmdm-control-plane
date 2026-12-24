-- Deployment-managed destinations are selected at outbound dispatch time.
-- This records only the custody source: neither a destination nor its path is
-- database state.
CREATE TYPE notification_destination_source AS ENUM ('sealed', 'process-configuration');

ALTER TABLE notification_sinks
    ADD COLUMN destination_source notification_destination_source NOT NULL DEFAULT 'sealed';

ALTER TABLE notification_sinks DROP CONSTRAINT notification_sinks_destination_check;
ALTER TABLE notification_sinks ADD CONSTRAINT notification_sinks_destination_check CHECK (
    (kind = 'email' AND destination_source = 'sealed' AND host IS NULL AND endpoint_url_revision_id IS NULL AND endpoint_url_dek_generation IS NULL AND endpoint_url_aad_version IS NULL AND endpoint_url_nonce IS NULL AND endpoint_url_ciphertext IS NULL AND endpoint_url_tag IS NULL AND email_recipient_revision_id IS NOT NULL AND email_recipient_dek_generation IS NOT NULL AND email_recipient_aad_version IS NOT NULL AND email_recipient_nonce IS NOT NULL AND email_recipient_ciphertext IS NOT NULL AND email_recipient_tag IS NOT NULL)
    OR (kind = 'email' AND destination_source = 'process-configuration' AND host IS NULL AND endpoint_url_revision_id IS NULL AND endpoint_url_dek_generation IS NULL AND endpoint_url_aad_version IS NULL AND endpoint_url_nonce IS NULL AND endpoint_url_ciphertext IS NULL AND endpoint_url_tag IS NULL AND email_recipient_revision_id IS NULL AND email_recipient_dek_generation IS NULL AND email_recipient_aad_version IS NULL AND email_recipient_nonce IS NULL AND email_recipient_ciphertext IS NULL AND email_recipient_tag IS NULL)
    OR (kind IN ('slack', 'webhook') AND destination_source = 'sealed' AND host IS NOT NULL AND endpoint_url_revision_id IS NOT NULL AND endpoint_url_dek_generation IS NOT NULL AND endpoint_url_aad_version IS NOT NULL AND endpoint_url_nonce IS NOT NULL AND endpoint_url_ciphertext IS NOT NULL AND endpoint_url_tag IS NOT NULL AND email_recipient_revision_id IS NULL AND email_recipient_dek_generation IS NULL AND email_recipient_aad_version IS NULL AND email_recipient_nonce IS NULL AND email_recipient_ciphertext IS NULL AND email_recipient_tag IS NULL)
    OR (kind = 'slack' AND destination_source = 'process-configuration' AND host IS NOT NULL AND endpoint_url_revision_id IS NULL AND endpoint_url_dek_generation IS NULL AND endpoint_url_aad_version IS NULL AND endpoint_url_nonce IS NULL AND endpoint_url_ciphertext IS NULL AND endpoint_url_tag IS NULL AND email_recipient_revision_id IS NULL AND email_recipient_dek_generation IS NULL AND email_recipient_aad_version IS NULL AND email_recipient_nonce IS NULL AND email_recipient_ciphertext IS NULL AND email_recipient_tag IS NULL)
);
