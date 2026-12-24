-- Only new activation-time allocations qualify on a later first fetch.
-- Retained bundles have no producer witness and keep the false default.
ALTER TABLE policy_effective_bundles
    ADD COLUMN setup_delivery_preissued boolean NOT NULL DEFAULT false;
