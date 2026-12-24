-- The schema is rebuilt whole, so the widened checks live at the original
-- table declarations. This registry makes the curated mapping revision an
-- independently inspectable data contract without guessing from cask tokens.
CREATE TABLE advisory_cask_cpe_mappings (
    token text PRIMARY KEY CHECK (token <> ''),
    cpe_vendor text NOT NULL CHECK (cpe_vendor <> ''),
    cpe_product text NOT NULL CHECK (cpe_product <> ''),
    confidence text NOT NULL CHECK (confidence = 'curated'),
    provenance text NOT NULL CHECK (provenance <> ''),
    catalogue_version text NOT NULL CHECK (catalogue_version <> '')
);

INSERT INTO advisory_cask_cpe_mappings
    (token, cpe_vendor, cpe_product, confidence, provenance, catalogue_version)
VALUES
    ('firefox', 'mozilla', 'firefox', 'curated', 'homebrew-cask-to-nvd-cpe:mozilla:firefox', '2026-08-11.1'),
    ('vlc', 'videolan', 'vlc_media_player', 'curated', 'homebrew-cask-to-nvd-cpe:videolan:vlc_media_player', '2026-08-11.1');

REVOKE ALL ON advisory_cask_cpe_mappings FROM PUBLIC;
GRANT SELECT ON advisory_cask_cpe_mappings TO brewmdm_app;
