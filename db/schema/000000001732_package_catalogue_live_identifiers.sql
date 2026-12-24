-- A retired catalogue entry gives up its identifiers, so that an app uploaded
-- with a wrong field can be uploaded again. Live entries stay unique.
ALTER TABLE public.mdm_package_catalogue_items
    DROP CONSTRAINT mdm_package_catalogue_items_installer_identifier_key,
    DROP CONSTRAINT mdm_package_catalogue_items_target_bundle_identifier_key;
CREATE UNIQUE INDEX mdm_package_catalogue_items_live_installer_identifier_key
    ON public.mdm_package_catalogue_items (installer_identifier) WHERE retired_at IS NULL;
CREATE UNIQUE INDEX mdm_package_catalogue_items_live_target_bundle_identifier_key
    ON public.mdm_package_catalogue_items (target_bundle_identifier) WHERE retired_at IS NULL;
