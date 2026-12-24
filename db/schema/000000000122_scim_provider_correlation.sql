-- Persist the immutable upstream issuer-and-subject state that a SCIM
-- externalId correlated to. It makes the provider identity boundary explicit
-- and prevents a later OIDC reconfiguration from silently rebinding SCIM.
ALTER TABLE scim_identities
    ADD COLUMN oidc_issuer text,
    ADD COLUMN oidc_subject text;

UPDATE scim_identities AS scim
SET oidc_issuer = oidc.issuer,
    oidc_subject = oidc.subject
FROM oidc_identities AS oidc
WHERE oidc.id = scim.oidc_identity_id;

ALTER TABLE scim_identities
    ALTER COLUMN oidc_issuer SET NOT NULL,
    ALTER COLUMN oidc_subject SET NOT NULL,
    ADD CONSTRAINT scim_identities_oidc_provider_state_check
        CHECK (oidc_issuer ~ '^https://[^[:space:]]+$' AND oidc_subject <> '');

CREATE UNIQUE INDEX scim_identities_oidc_provider_state_idx
    ON scim_identities (oidc_issuer, oidc_subject);

REVOKE ALL ON scim_identities FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON scim_identities TO brewmdm_app;
