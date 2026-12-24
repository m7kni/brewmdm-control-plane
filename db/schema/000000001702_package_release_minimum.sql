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
