-- The short version a package names for its target app. A Mac's app list gives
-- only short versions, so a package identified by its build is compared by this.
-- NULL for a definitions package and for revisions admitted before this column.
ALTER TABLE public.mdm_package_catalogue_revisions
    ADD COLUMN target_short_version text
    CHECK (target_short_version IS NULL OR octet_length(target_short_version) BETWEEN 1 AND 255);
