-- Package-first inventory is a derived read model. It is rebuilt whenever a
-- device's current inventory head advances, so browser reads never aggregate
-- the fleet-wide current-package projection themselves.
CREATE TABLE homebrew_inventory_package_rollups (
    kind text NOT NULL CHECK (kind IN ('formula', 'cask')),
    tap_key text NOT NULL,
    token text NOT NULL CHECK (token <> ''),
    devices_installed bigint NOT NULL CHECK (devices_installed > 0),
    outdated_devices bigint NOT NULL CHECK (outdated_devices >= 0 AND outdated_devices <= devices_installed),
    as_of timestamptz NOT NULL,
    PRIMARY KEY (kind, tap_key, token)
);

CREATE INDEX homebrew_inventory_package_rollups_browse_idx
    ON homebrew_inventory_package_rollups (kind, token, tap_key);

REVOKE ALL ON homebrew_inventory_package_rollups FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON homebrew_inventory_package_rollups TO brewmdm_app;
