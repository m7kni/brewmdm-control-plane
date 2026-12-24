-- #4673: a key follows its package or App Store assignment to the row that
-- replaces it, and is released only after withdrawal.

-- A change to one of these assignments ends its row and adds another. The key
-- follows to the new row, whoever makes the change, so that a key always names
-- the newest assignment of its item or app to its group.
CREATE FUNCTION public.fleet_config_follow_assignment() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
BEGIN
    IF TG_TABLE_NAME = 'mdm_package_catalogue_assignments' THEN
        UPDATE public.fleet_config_resource_keys AS bound SET resource_id = NEW.id
            FROM public.mdm_package_catalogue_assignments AS previous
            WHERE bound.resource_class = 'package_assignment' AND bound.resource_id = previous.id AND previous.id <> NEW.id
              AND previous.item_id = NEW.item_id AND previous.group_id = NEW.group_id;
    ELSE
        UPDATE public.fleet_config_resource_keys AS bound SET resource_id = NEW.id
            FROM public.mdm_apps_books_group_assignments AS previous
            WHERE bound.resource_class = 'app_store_assignment' AND bound.resource_id = previous.id AND previous.id <> NEW.id
              AND previous.unit_id = NEW.unit_id AND previous.adam_id = NEW.adam_id
              AND previous.pricing_param = NEW.pricing_param AND previous.group_id = NEW.group_id;
    END IF;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION public.fleet_config_follow_assignment() FROM PUBLIC;
CREATE TRIGGER fleet_config_follow_package_assignment AFTER INSERT ON mdm_package_catalogue_assignments
    FOR EACH ROW WHEN (NEW.group_id IS NOT NULL) EXECUTE FUNCTION public.fleet_config_follow_assignment();
CREATE TRIGGER fleet_config_follow_app_store_assignment AFTER INSERT ON mdm_apps_books_group_assignments
    FOR EACH ROW EXECUTE FUNCTION public.fleet_config_follow_assignment();

-- An explicit absent resource ends Git's ownership of an assignment. The row
-- stays as history, so only one that has been withdrawn gives up its key.
CREATE FUNCTION public.fleet_config_release_assignment(target_class text, target_id uuid) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
BEGIN
    IF target_class NOT IN ('package_assignment', 'app_store_assignment') THEN
        RAISE EXCEPTION 'invalid fleet configuration resource class' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    IF EXISTS (SELECT 1 FROM public.mdm_package_catalogue_assignments WHERE id = target_id AND withdrawn_at IS NULL)
        OR EXISTS (SELECT 1 FROM public.mdm_apps_books_group_assignments WHERE id = target_id AND removed_at IS NULL) THEN
        RAISE EXCEPTION 'assignment has not been withdrawn' USING ERRCODE = 'foreign_key_violation';
    END IF;
    DELETE FROM public.fleet_config_resource_keys WHERE resource_class = target_class AND resource_id = target_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'fleet configuration resource not found' USING ERRCODE = 'no_data_found';
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION public.fleet_config_release_assignment(text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.fleet_config_release_assignment(text, uuid) TO brewmdm_app;
