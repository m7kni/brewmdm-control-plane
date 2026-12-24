-- Bind new step-ups to their initiating session independently of the callback
-- cookie. Retain the outcome only for the existing bounded attempt lifetime.
ALTER TABLE oidc_authorization_attempts
    ADD COLUMN step_up_session_id uuid,
    ADD COLUMN step_up_outcome text,
    ADD CONSTRAINT oidc_attempt_step_up_outcome_check CHECK (
        step_up_outcome IS NULL OR (step_up_session_id IS NOT NULL AND (
            step_up_outcome = 'cancelled' OR
            (step_up_outcome = 'completed' AND consumed_at IS NOT NULL)
        ))
    );
