-- A revision admitted before short versions were stored may acquire its
-- missing value independently of approval. No other field may move with it.
GRANT UPDATE (target_short_version) ON public.mdm_package_catalogue_revisions TO brewmdm_app;

CREATE OR REPLACE FUNCTION public.mdm_package_catalogue_revisions_approve_once() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NEW.target_short_version IS DISTINCT FROM OLD.target_short_version THEN
        IF OLD.target_short_version IS NOT NULL OR NEW.target_short_version IS NULL
            OR OLD.retired_at IS NOT NULL OR OLD.definition_files IS NOT NULL
            OR (to_jsonb(NEW) - 'target_short_version') IS DISTINCT FROM (to_jsonb(OLD) - 'target_short_version')
            OR NOT EXISTS (SELECT 1 FROM public.mdm_package_catalogue_items
                WHERE id=OLD.item_id AND retired_at IS NULL AND delivery_route<>'definitions' FOR SHARE) THEN
            RAISE EXCEPTION 'a live app revision may fill its missing short version once' USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.retired_at IS DISTINCT FROM OLD.retired_at THEN
        IF OLD.retired_at IS NOT NULL OR NEW.retired_at IS NULL
            OR (to_jsonb(NEW) - 'retired_at') IS DISTINCT FROM (to_jsonb(OLD) - 'retired_at')
            OR EXISTS (SELECT 1 FROM public.mdm_package_catalogue_items WHERE id=OLD.item_id AND active_revision_id=OLD.id) THEN
            RAISE EXCEPTION 'package catalogue revision retirement must preserve history and clear its active pointer' USING ERRCODE = 'check_violation';
        END IF;
    ELSIF OLD.approved_at IS NOT NULL OR NEW.approved_at IS NULL OR OLD.retired_at IS NOT NULL
        OR EXISTS (SELECT 1 FROM public.mdm_package_catalogue_items WHERE id=OLD.item_id AND retired_at IS NOT NULL) THEN
        RAISE EXCEPTION 'package catalogue revision approval is recorded once on a live revision' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
