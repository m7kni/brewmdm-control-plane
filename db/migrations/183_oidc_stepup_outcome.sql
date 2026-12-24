-- brewmdm-migration: 183
-- from-digest: 5b32e1e67c4bdcd248fbd6e93286384c349a1568c88930451da3ee1e6fee5aeb
-- to-digest: 71727d360c49d1294c2919fd334a12105321374c6ff9405e3bfdc40b7034b27f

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
