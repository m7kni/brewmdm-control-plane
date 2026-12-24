-- brewmdm-migration: 049
-- from-digest: 4c5184c098f4d7ede54003639695a180435bc2c3dbb436512c7757465fe879ca
-- to-digest: d1768852814f585286b8eb73569f72bf3d7ba3953106674d6ed21cdc0be7b206
-- Resource ownership survives omission and suspension. Only explicit deletion
-- of the persisted identity removes its mapping and ownership projection.
CREATE TABLE fleet_config_ownership_suspensions (
    id uuid PRIMARY KEY,
    resource_key text NOT NULL,
    receipt_id uuid NOT NULL REFERENCES fleet_config_apply_receipts(id),
    actor_user_id uuid NOT NULL REFERENCES users(id),
    -- Preserve the historical UUID while allowing expired-session retention.
    session_id uuid NOT NULL,
    reason text NOT NULL CHECK (btrim(reason) <> ''),
    occurred_at timestamptz NOT NULL
);
CREATE TABLE fleet_config_resource_ownership (
    resource_key text PRIMARY KEY REFERENCES fleet_config_resource_keys(resource_key) ON DELETE CASCADE,
    receipt_id uuid NOT NULL REFERENCES fleet_config_apply_receipts(id),
    desired bytea NOT NULL CHECK (octet_length(desired) > 0),
    state text NOT NULL CHECK (state IN ('code-owned','suspended')),
    version bigint NOT NULL CHECK (version > 0),
    suspension_id uuid REFERENCES fleet_config_ownership_suspensions(id),
    CHECK ((state = 'suspended') = (suspension_id IS NOT NULL))
);
-- The suspension ledger remains immutable even after a later apply or delete.
REVOKE ALL ON fleet_config_ownership_suspensions, fleet_config_resource_ownership FROM PUBLIC;
GRANT SELECT, INSERT ON fleet_config_ownership_suspensions TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE ON fleet_config_resource_ownership TO brewmdm_app;
GRANT UPDATE (receipt_id) ON fleet_config_resource_keys TO brewmdm_app;
