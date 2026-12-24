-- brewmdm-migration: 173
-- from-digest: d7540daa72abb95bdff16529a5ad6f5b181d5fbf5542748f8af182c10a91b145
-- to-digest: a2e4648b1d60a26415cddab83b79c2f37d0ac22123da5914dd13a17e041a5caf

-- Custom-role derivation (#1505): name_fold is the database's own simple case
-- fold of name, and a capability rewrite advances the role's revision.
--
-- pg_c_utf8 folds by simple Unicode case mapping whatever the database locale.
-- name_fold was written by the application, so a value not derived from name
-- could get past the reserved-name check. A generated column has no writer, so
-- the column, its check and its index are rebuilt under their old names. A
-- stored role whose name folds to a reserved name, or to another live role's,
-- stops the upgrade: an operator renames or retires it first.
ALTER TABLE custom_roles DROP COLUMN name_fold;
ALTER TABLE custom_roles
    ADD COLUMN name_fold text NOT NULL GENERATED ALWAYS AS (pg_catalog.casefold(name COLLATE pg_catalog.pg_c_utf8)) STORED,
    ADD CONSTRAINT custom_roles_reserved_name_check CHECK (name_fold NOT IN ('owner', 'admin', 'operator', 'auditor', 'custom'));
CREATE UNIQUE INDEX custom_roles_live_name_idx ON custom_roles (name_fold) WHERE retired_at IS NULL;

-- A transaction that changes a role's capability set commits a higher revision,
-- whatever its writer does. custom_roles_enforce_transition makes every update
-- of a role advance it, so a row version this transaction wrote is already
-- ahead of the committed one (or is a role nobody else has seen) and needs no
-- second advance. A version written under a live savepoint carries that
-- savepoint's id and is advanced again, which is only higher. The actor and
-- time of an edit stay the writer's to record.
CREATE FUNCTION advance_custom_role_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    changed uuid[];
BEGIN
    IF TG_OP = 'INSERT' THEN
        changed := ARRAY(SELECT DISTINCT role_id FROM added);
    ELSIF TG_OP = 'DELETE' THEN
        changed := ARRAY(SELECT DISTINCT role_id FROM removed);
    ELSE
        changed := ARRAY(
            SELECT role_id FROM (SELECT role_id, capability FROM removed EXCEPT SELECT role_id, capability FROM added) AS lost
            UNION
            SELECT role_id FROM (SELECT role_id, capability FROM added EXCEPT SELECT role_id, capability FROM removed) AS gained);
    END IF;
    UPDATE public.custom_roles SET revision = revision + 1
    WHERE id = ANY (changed) AND xmin <> pg_current_xact_id()::xid;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION advance_custom_role_revision() FROM PUBLIC;
CREATE TRIGGER custom_role_capabilities_advance_on_insert
    AFTER INSERT ON custom_role_capabilities REFERENCING NEW TABLE AS added
    FOR EACH STATEMENT EXECUTE FUNCTION advance_custom_role_revision();
CREATE TRIGGER custom_role_capabilities_advance_on_delete
    AFTER DELETE ON custom_role_capabilities REFERENCING OLD TABLE AS removed
    FOR EACH STATEMENT EXECUTE FUNCTION advance_custom_role_revision();
CREATE TRIGGER custom_role_capabilities_advance_on_update
    AFTER UPDATE ON custom_role_capabilities REFERENCING OLD TABLE AS removed NEW TABLE AS added
    FOR EACH STATEMENT EXECUTE FUNCTION advance_custom_role_revision();