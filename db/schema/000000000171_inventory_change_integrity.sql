CREATE FUNCTION enforce_inventory_change_ledger_integrity()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    target_device_id uuid;
    target_observation_id uuid;
    observation_outcome text;
    changes_complete boolean;
BEGIN
    IF TG_TABLE_NAME = 'homebrew_inventory_observations' THEN
        target_device_id := NEW.device_id;
        target_observation_id := NEW.observation_id;
    ELSE
        target_device_id := OLD.device_id;
        target_observation_id := OLD.after_observation_id;
    END IF;

    SELECT projection_outcome, package_changes_complete
      INTO observation_outcome, changes_complete
      FROM public.homebrew_inventory_observations
     WHERE device_id = target_device_id
       AND observation_id = target_observation_id;

    IF FOUND
       AND observation_outcome = 'advanced-changed'
       AND changes_complete
       AND NOT EXISTS (
           SELECT 1
             FROM public.device_homebrew_inventory_package_changes
            WHERE device_id = target_device_id
              AND after_observation_id = target_observation_id
       )
    THEN
        RAISE EXCEPTION
            'advanced-changed inventory observation %/% has no package-change rows',
            target_device_id, target_observation_id;
    END IF;

    RETURN COALESCE(NEW, OLD);
END;
$$;

REVOKE ALL ON FUNCTION enforce_inventory_change_ledger_integrity() FROM PUBLIC;

CREATE CONSTRAINT TRIGGER inventory_observation_change_ledger_integrity
AFTER INSERT OR UPDATE OF projection_outcome, package_changes_complete
ON public.homebrew_inventory_observations
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
EXECUTE FUNCTION enforce_inventory_change_ledger_integrity();

CREATE CONSTRAINT TRIGGER inventory_package_change_ledger_integrity
AFTER DELETE
ON public.device_homebrew_inventory_package_changes
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW
EXECUTE FUNCTION enforce_inventory_change_ledger_integrity();
