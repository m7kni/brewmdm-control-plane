-- Retained URLs are immutable evidence, not current origin authority. Nonunique
-- identities are deliberate: legacy ambiguity is refused by the bounded reader.
CREATE INDEX mdm_enterprise_application_manifest_identity_idx
    ON mdm_enterprise_application_deliveries USING btree
    ((substring(manifest_url FROM '^https://[^/?#@]+/mdm/v1/applications/([0-9a-f]{32})/manifest$')));
CREATE INDEX mdm_agent_package_manifest_identity_idx
    ON mdm_agent_package_deliveries USING btree
    ((substring(manifest_url FROM '^https://[^/?#@]+/mdm/v1/applications/([0-9a-f]{32})/manifest$')))
    WHERE route = 'declaration';
