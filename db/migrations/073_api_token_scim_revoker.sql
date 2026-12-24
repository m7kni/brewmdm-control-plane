-- brewmdm-migration: 073
-- from-digest: 5428c050a5561c36905b228efa521149d769fe57d03227d09e6bbd4e2368c246
-- to-digest: d77a985912fe92e2b831900acb7ddd9159d8c06b03b1326ccca19bd1e9732d52
-- SCIM deprovisioning revokes the deprovisioned user's API tokens (BMC-0358).
-- Its actor is the SCIM bearer credential, not a user, so a revoked token
-- names exactly one revoker: a user or a SCIM credential. The parallel typed
-- reference mirrors the audit ledger's actor_user_id/actor_token_id columns
-- and keeps both foreign keys exact. The ledger gains the matching actor kind,
-- which may only record a revocation.
ALTER TABLE api_tokens ADD COLUMN revoked_by_scim_credential_id uuid REFERENCES scim_bearer_credentials(id);
ALTER TABLE api_tokens DROP CONSTRAINT api_tokens_check1;
ALTER TABLE api_tokens ADD CONSTRAINT api_tokens_revoker_check CHECK (
    (revoked_at IS NULL AND revoked_by_user_id IS NULL AND revoked_by_scim_credential_id IS NULL)
    OR (revoked_at IS NOT NULL AND num_nonnulls(revoked_by_user_id, revoked_by_scim_credential_id) = 1)
);

ALTER TABLE api_token_audit_events ADD COLUMN actor_scim_credential_id uuid REFERENCES scim_bearer_credentials(id);
ALTER TABLE api_token_audit_events DROP CONSTRAINT api_token_audit_events_actor_kind_check;
ALTER TABLE api_token_audit_events ADD CONSTRAINT api_token_audit_events_actor_kind_check CHECK (
    actor_kind IN ('browser-user', 'api-token', 'scim-credential')
);
ALTER TABLE api_token_audit_events DROP CONSTRAINT api_token_audit_events_check;
ALTER TABLE api_token_audit_events ADD CONSTRAINT api_token_audit_events_actor_check CHECK (
    (actor_kind = 'browser-user' AND actor_user_id IS NOT NULL AND actor_token_id IS NULL AND actor_scim_credential_id IS NULL)
    OR (actor_kind = 'api-token' AND actor_user_id IS NULL AND actor_token_id IS NOT NULL AND actor_scim_credential_id IS NULL)
    OR (actor_kind = 'scim-credential' AND operation = 'revoke' AND actor_user_id IS NULL AND actor_token_id IS NULL AND actor_scim_credential_id IS NOT NULL)
);
