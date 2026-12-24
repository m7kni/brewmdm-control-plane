-- Package taxonomy is deliberately a catalogue-side projection. Inventory
-- remains the authority for installation counts; automatic tags are derived
-- from versioned metadata and an override remains independent of refreshes.
CREATE TABLE package_taxonomy_catalogue (
    package_kind text NOT NULL CHECK (package_kind IN ('formula', 'cask')),
    tap_key text NOT NULL,
    token text NOT NULL CHECK (token <> ''),
    description text NOT NULL,
    upstream_homepage text NOT NULL,
    metadata_digest bytea NOT NULL CHECK (octet_length(metadata_digest) = 32),
    derivation_version text NOT NULL CHECK (derivation_version <> ''),
    automatic_tags text[] NOT NULL,
    derived_at timestamptz NOT NULL,
    PRIMARY KEY (package_kind, tap_key, token)
);

CREATE TABLE package_taxonomy_overrides (
    package_kind text NOT NULL,
    tap_key text NOT NULL,
    token text NOT NULL,
    operator_tags text[] NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (package_kind, tap_key, token),
    FOREIGN KEY (package_kind, tap_key, token)
        REFERENCES package_taxonomy_catalogue (package_kind, tap_key, token)
        ON DELETE NO ACTION
        DEFERRABLE INITIALLY DEFERRED
);

CREATE INDEX package_taxonomy_catalogue_automatic_tags_idx
    ON package_taxonomy_catalogue USING gin (automatic_tags);
CREATE INDEX package_taxonomy_overrides_operator_tags_idx
    ON package_taxonomy_overrides USING gin (operator_tags);

REVOKE ALL ON package_taxonomy_catalogue, package_taxonomy_overrides FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON package_taxonomy_catalogue TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON package_taxonomy_overrides TO brewmdm_app;
