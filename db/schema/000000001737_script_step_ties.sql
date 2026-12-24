-- A step of a package script runs on the Mac, and at the script revision, that its
-- run request names. The key adds nothing to the request's own id; it only lets the
-- step point at all four values. Whether the package still approves that revision is
-- no key: an approval changes while old steps stay. The code checks it each time,
-- just before it signs the script for the Mac.
ALTER TABLE public.managed_script_run_requests
    ADD CONSTRAINT managed_script_run_requests_run_key UNIQUE (id, device_id, script_id, script_revision);
ALTER TABLE public.mdm_package_catalogue_script_steps
    DROP CONSTRAINT mdm_package_catalogue_script_steps_request_id_fkey,
    ADD CONSTRAINT mdm_package_catalogue_script_steps_request_fkey
    FOREIGN KEY (request_id, device_id, script_id, script_revision)
    REFERENCES public.managed_script_run_requests (id, device_id, script_id, script_revision) ON DELETE CASCADE;

-- One pre-install pass lets one package through, and a package goes on one pass. A
-- post-install script may run again after the same package, so its steps may repeat.
CREATE UNIQUE INDEX mdm_package_catalogue_script_steps_pass_idx
    ON public.mdm_package_catalogue_script_steps (delivery_id) WHERE stage = 'pre-install';

-- A step keeps the package that it named first, so a used pass stays used. The server
-- must be able to fill the column in, and no grant or check can say "only once".
CREATE FUNCTION public.refuse_script_step_delivery_change() RETURNS trigger
LANGUAGE plpgsql SET search_path = '' AS $$
BEGIN
    RAISE EXCEPTION 'a script step keeps its package' USING ERRCODE = 'check_violation';
END
$$;
REVOKE ALL ON FUNCTION public.refuse_script_step_delivery_change() FROM PUBLIC;
CREATE TRIGGER mdm_package_catalogue_script_steps_delivery_once
    BEFORE UPDATE OF delivery_id ON public.mdm_package_catalogue_script_steps
    FOR EACH ROW WHEN (OLD.delivery_id IS NOT NULL AND NEW.delivery_id IS DISTINCT FROM OLD.delivery_id)
    EXECUTE FUNCTION public.refuse_script_step_delivery_change();
