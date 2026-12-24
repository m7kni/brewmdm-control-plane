-- brewmdm-migration: 114
-- from-digest: a9feaffb43b351e01f959705943f049696408b5d42c9b9335e91eb75d2616f71
-- to-digest: 6be882e90f77e0af4908464c4e7c3e492fe9fb8323ce7619a4c0adddad8a54e9
-- Retained URLs are immutable evidence, not current origin authority. Nonunique
-- identities are deliberate: legacy ambiguity is refused by the bounded reader.
CREATE INDEX mdm_enterprise_application_manifest_identity_idx
    ON mdm_enterprise_application_deliveries USING btree
    ((substring(manifest_url FROM '^https://[^/?#@]+/mdm/v1/applications/([0-9a-f]{32})/manifest$')));
CREATE INDEX mdm_agent_package_manifest_identity_idx
    ON mdm_agent_package_deliveries USING btree
    ((substring(manifest_url FROM '^https://[^/?#@]+/mdm/v1/applications/([0-9a-f]{32})/manifest$')))
    WHERE route = 'declaration';
