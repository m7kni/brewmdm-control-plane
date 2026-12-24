-- brewmdm-migration: 305
-- from-digest: dff7e9b60472cbbb864a733a3ef145d0a6be28df49685d764e8367aac05d856e
-- to-digest: 551e08c287e3974103d27aa995fc4d916993f7922d00ee8c93e5ddf1558483ef
-- The switch to signed script work (#4650). This step is NOT safe for the code before
-- it: it ends work that the older code still runs. It lands with the code of #4650,
-- never ahead of it.

-- Scripts reach a Mac only as signed script work from here on, so every group
-- assignment and every open run of an existing revision ends, whichever user mode
-- it had. Nothing is converted: an administrator publishes and approves a revision
-- that names who it runs as. Past runs, permits and attempts are untouched.
UPDATE public.managed_script_assignments SET removed_at = clock_timestamp() WHERE removed_at IS NULL;
UPDATE public.managed_script_run_requests SET completed_at = clock_timestamp() WHERE completed_at IS NULL;

-- No Mac runs an older attribute script until an administrator chooses who it runs
-- as. Nothing would renew its values, and a group rule reads a value of any age,
-- so they go stale now, as they do when a script changes. A new run clears that.
UPDATE public.custom_attribute_values SET stale = true WHERE source = 'script' AND NOT stale;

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

-- A scheduled evaluation of a group's rule can move members, and nobody asked for
-- it. That event names no person: it says that the schedule caused it, and it can
-- change nothing but members. Every other change still names the person who made it.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_device_group_change_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_device_group_change_check CHECK (
    CASE
        WHEN event_type NOT IN ('device-group.created', 'device-group.updated') THEN true
        WHEN event_type = 'device-group.updated' AND data ? 'trigger' THEN (
            actor_user_id IS NULL
            AND actor_device_id IS NULL
            AND subject_id IS NOT NULL
            AND data = '{"schemaVersion": 1, "trigger": "schedule", "changes": ["members"]}'::jsonb
        ) IS TRUE
        ELSE (
            actor_user_id IS NOT NULL
            AND actor_device_id IS NULL
            AND subject_id IS NOT NULL
            AND data->'schemaVersion' = '1'::jsonb
            AND data - 'schemaVersion' - 'changes' - 'agentCredentialId' = '{}'::jsonb
            AND (NOT data ? 'agentCredentialId' OR (
                jsonb_typeof(data->'agentCredentialId') = 'string'
                AND data->>'agentCredentialId' ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'))
            AND CASE
                WHEN event_type = 'device-group.created' THEN NOT data ? 'changes'
                WHEN jsonb_typeof(data->'changes') = 'array' THEN
                    jsonb_array_length(data->'changes') BETWEEN 1 AND 4
                    AND data->'changes' <@ '["name", "description", "members", "priority"]'::jsonb
                ELSE false
            END
        ) IS TRUE
    END
) NOT VALID;
