-- brewmdm-migration: 034
-- from-digest: c4b14c561567781a5945c6d535d35016da5ed87c64aed82884c9f3ad71a90a24
-- to-digest: 625943ddb592651f1973c0bc748ecb41be8a29d5da4edfa8d10690dd8328df86
-- Latest successful general authentication, independent of session retention.
CREATE TABLE auth_user_sign_in_summaries (
    user_id uuid PRIMARY KEY REFERENCES users(id),
    session_id uuid NOT NULL,
    signed_in_at timestamptz NOT NULL,
    method text CHECK (method IN ('passkey', 'development', 'email', 'sso'))
);
REVOKE ALL ON auth_user_sign_in_summaries FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON auth_user_sign_in_summaries TO brewmdm_app;

INSERT INTO auth_user_sign_in_summaries(user_id,session_id,signed_in_at,method)
SELECT DISTINCT ON (s.user_id) s.user_id,s.id,s.created_at,
 CASE WHEN identity.id IS NOT NULL THEN 'sso'
      WHEN credential.credential_kind IN ('passkey','development') THEN credential.credential_kind
      ELSE NULL END
FROM sessions s
LEFT JOIN oidc_identities identity ON identity.id=s.oidc_identity_id AND identity.user_id=s.user_id
LEFT JOIN user_credentials credential ON credential.id=s.fresh_credential_id AND credential.user_id=s.user_id
WHERE s.scope='general'
ORDER BY s.user_id,s.created_at DESC,s.id DESC;
