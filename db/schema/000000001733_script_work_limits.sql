-- A library script may now be as long, and run for as long, as signed script work
-- allows. Revisions that exist already keep the text they have.
ALTER TABLE public.managed_script_revisions
    DROP CONSTRAINT managed_script_revisions_body_check,
    ADD CONSTRAINT managed_script_revisions_body_check
    CHECK (octet_length(body) BETWEEN 1 AND 65536),
    DROP CONSTRAINT managed_script_revisions_parameters_check,
    ADD CONSTRAINT managed_script_revisions_parameters_check
    CHECK (jsonb_typeof(parameters) = 'array' AND jsonb_array_length(parameters) <= 32),
    DROP CONSTRAINT managed_script_revisions_timeout_milliseconds_check,
    ADD CONSTRAINT managed_script_revisions_timeout_milliseconds_check
    CHECK (timeout_milliseconds BETWEEN 1 AND 3600000);

-- One Mac's results of the last 24 hours, whose size the server bounds.
CREATE INDEX script_work_runs_device_received_idx ON public.script_work_runs (device_id, received_at);
