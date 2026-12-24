-- Authenticator-loss recovery tokens and their encrypted delivery payloads are
-- transient authority material. Retention may delete only old terminal token
-- parents; ON DELETE CASCADE removes the corresponding encrypted delivery.
GRANT DELETE ON authenticator_loss_recovery_tokens TO brewmdm_app;
GRANT SELECT (token_id, state) ON authenticator_loss_recovery_deliveries TO brewmdm_app;

CREATE INDEX retention_authenticator_loss_recovery_token_candidates_idx
    ON authenticator_loss_recovery_tokens (expires_at, id);
