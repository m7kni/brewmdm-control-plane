-- brewmdm-migration: 280
-- from-digest: addfdfb4a7ac9d8d92480d208f4bd4c0d468b8f842962db49099135c170c6740
-- to-digest: 7a19ea6e46b13aceb6c8ff078845f7ed3b81153bc652228d5d7f42cf5e9a80da
-- Only admission of new bytes can supply a signed install minimum. Older
-- revisions stay unknown, including on a replay of their package digest.
ALTER TABLE public.mdm_package_catalogue_revisions
    ADD COLUMN minimum_macos text,
    ADD COLUMN minimum_macos_source text,
    ADD CONSTRAINT package_release_minimum CHECK (
        (minimum_macos IS NULL AND minimum_macos_source IS NULL) OR
        (minimum_macos IS NOT NULL AND minimum_macos_source IS NOT NULL
         AND minimum_macos ~ '^[1-9][0-9]{0,2}([.](0|[1-9][0-9]{0,2})){0,2}$'
         AND minimum_macos_source = 'signed-distribution')
    );
