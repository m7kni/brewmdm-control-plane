-- Latest successful general authentication, independent of session retention.
CREATE TABLE auth_user_sign_in_summaries (
    user_id uuid PRIMARY KEY REFERENCES users(id),
    session_id uuid NOT NULL,
    signed_in_at timestamptz NOT NULL,
    method text CHECK (method IN ('passkey', 'development', 'email', 'sso'))
);
REVOKE ALL ON auth_user_sign_in_summaries FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON auth_user_sign_in_summaries TO brewmdm_app;
