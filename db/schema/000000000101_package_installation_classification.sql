-- installedOnRequest is reported per installed formula version. A package is
-- explicit when any current version was requested; otherwise it is transitive.
CREATE TABLE homebrew_inventory_package_installation_rollups (
    kind text NOT NULL CHECK (kind IN ('formula', 'cask')),
    tap_key text NOT NULL,
    token text NOT NULL CHECK (token <> ''),
    installation text NOT NULL CHECK (installation IN ('explicit', 'transitive')),
    PRIMARY KEY (kind, tap_key, token)
);

CREATE INDEX homebrew_inventory_package_installation_explicit_browse_idx
    ON homebrew_inventory_package_installation_rollups (kind, token, tap_key)
    WHERE installation = 'explicit';

REVOKE ALL ON homebrew_inventory_package_installation_rollups FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON homebrew_inventory_package_installation_rollups TO brewmdm_app;

-- This migration runs after existing tables on upgraded databases, but schema
-- tools parse fragments lexically. Dynamic SQL keeps a fresh schema build
-- order-independent while populating an already-running database immediately.
DO $$
BEGIN
    IF to_regclass('homebrew_inventory_package_rollups') IS NOT NULL THEN
        EXECUTE $sql$
            INSERT INTO homebrew_inventory_package_installation_rollups (kind, tap_key, token, installation)
            SELECT package.kind, package.tap_key, package.token,
                   CASE WHEN bool_or(
                       package.kind = 'cask' OR EXISTS (
                           SELECT 1
                           FROM jsonb_array_elements(package.facts->'installed') AS installed(version)
                           WHERE (installed.version->>'installedOnRequest')::boolean
                       )
                   ) THEN 'explicit' ELSE 'transitive' END
            FROM device_homebrew_inventory_current_packages AS package
            GROUP BY package.kind, package.tap_key, package.token
            ON CONFLICT (kind, tap_key, token) DO UPDATE
            SET installation = EXCLUDED.installation
        $sql$;
    END IF;
END $$;
