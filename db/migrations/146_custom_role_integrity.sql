-- brewmdm-migration: 146
-- from-digest: b48093e4bf8847818e4a880aaf08be965776129cd583022fa7d76389bf98cf92
-- to-digest: debf3f786674283eb6a519269e3b5082aa6c923eddee17a3ccaffa792ed43662

-- Structural custom-role durability (#1505). Keep the existing paired-null
-- retirement check; once recorded, neither half of the retirement may change.
CREATE FUNCTION enforce_custom_role_transition() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF OLD.retired_at IS NOT NULL AND
       (NEW.retired_at IS DISTINCT FROM OLD.retired_at OR
        NEW.retired_by_user_id IS DISTINCT FROM OLD.retired_by_user_id) THEN
        RAISE EXCEPTION 'custom role retirement is immutable'
            USING ERRCODE = '23514', CONSTRAINT = 'custom_roles_retirement_immutable';
    END IF;
    IF NEW.revision <= OLD.revision THEN
        RAISE EXCEPTION 'custom role revision must increase'
            USING ERRCODE = '23514', CONSTRAINT = 'custom_roles_revision_advances';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION enforce_custom_role_transition() FROM PUBLIC;
CREATE TRIGGER custom_roles_enforce_transition BEFORE UPDATE ON custom_roles
    FOR EACH ROW EXECUTE FUNCTION enforce_custom_role_transition();

CREATE FUNCTION require_live_custom_role_for_capability() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    parent_retired_at timestamptz;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF (NEW.role_id, NEW.capability) IS NOT DISTINCT FROM (OLD.role_id, OLD.capability) THEN
            RETURN NEW;
        END IF;
    END IF;

    -- Lock before inspecting retirement. The foreign key's KEY SHARE does not
    -- conflict with a retirement update, which does not change the parent key.
    SELECT retired_at INTO parent_retired_at
    FROM public.custom_roles WHERE id = NEW.role_id FOR NO KEY UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'custom role capability has no parent role'
            USING ERRCODE = '23503', CONSTRAINT = 'custom_role_capabilities_role_id_fkey';
    END IF;
    IF parent_retired_at IS NOT NULL THEN
        RAISE EXCEPTION 'custom role capability requires a live parent role'
            USING ERRCODE = '23514', CONSTRAINT = 'custom_role_capabilities_live_parent';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION require_live_custom_role_for_capability() FROM PUBLIC;
CREATE TRIGGER custom_role_capabilities_require_live_parent
    BEFORE INSERT OR UPDATE OF role_id, capability ON custom_role_capabilities
    FOR EACH ROW EXECUTE FUNCTION require_live_custom_role_for_capability();
