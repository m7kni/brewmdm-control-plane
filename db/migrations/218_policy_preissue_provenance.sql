-- brewmdm-migration: 218
-- from-digest: 8aeb34af04a228b3024385407f8da3df7bd84549da32cbeb72484f202db11a22
-- to-digest: 4c4619c7443820aa3061387b8963df5696afd933b0b2fd8ecd712a0a7275a071

-- Only new activation-time allocations qualify on a later first fetch.
-- Retained bundles have no producer witness and keep the false default.
ALTER TABLE policy_effective_bundles
    ADD COLUMN setup_delivery_preissued boolean NOT NULL DEFAULT false;
