-- brewmdm-migration: 318
-- from-digest: 3962984c2cd708eee01c63d52857ad328c6d33e95c715ccae4866ae72b2249c9
-- to-digest: 6e3df47ff2f534f90de8ec645c9dc72a8cf83a44a16cb7890641aeacef047571
-- Resolve a scheduled operation or campaign without walking past schedules.
CREATE INDEX operation_schedules_operation_idx ON public.operation_schedules(operation_id)
    WHERE operation_id IS NOT NULL;
CREATE INDEX operation_schedules_campaign_idx ON public.operation_schedules(campaign_id)
    WHERE campaign_id IS NOT NULL;

-- A missing requester denotes server work, including commands queued before
-- this version could record the person. Never infer one from a device owner.
ALTER TABLE public.mdm_commands
    ADD COLUMN requested_by_user_id uuid REFERENCES public.users(id),
    ADD COLUMN request_authority text,
    ADD CONSTRAINT mdm_command_request_authority CHECK (
        (requested_by_user_id IS NULL) = (request_authority IS NULL)
        AND request_authority <> ''
    ) NOT VALID;

ALTER TABLE public.mdm_enrolment_queue ADD COLUMN closed_reason text,
    ADD CONSTRAINT mdm_command_closed_reason CHECK (
        closed_reason IS NULL OR (closed_reason = 'requester-ended' AND state = 'cancelled')
    ) NOT VALID;
GRANT UPDATE (closed_reason) ON public.mdm_enrolment_queue TO brewmdm_app;

ALTER TABLE public.command_targets ADD COLUMN closed_reason text,
    ADD CONSTRAINT command_target_closed_reason CHECK (
        closed_reason IS NULL OR (closed_reason = 'requester-ended' AND state = 'failed')
    ) NOT VALID;
GRANT UPDATE (closed_reason) ON public.command_targets TO brewmdm_app;

-- Record the additional right at submission, before the new tap itself
-- can count as a known remote. A queued tap without a delivery attempt
-- cannot have a result, so record its closure separately from results.
ALTER TABLE public.tap_operations ADD COLUMN requires_software_manage boolean;
ALTER TABLE public.tap_operation_targets ADD COLUMN closed_reason text,
    ADD CONSTRAINT tap_target_closed_reason CHECK (
        closed_reason IS NULL OR (closed_reason = 'requester-ended' AND state = 'queued')
    ) NOT VALID;
GRANT UPDATE (closed_reason) ON public.tap_operation_targets TO brewmdm_app;
ALTER TABLE public.operation_targets ADD COLUMN requires_software_manage boolean;
