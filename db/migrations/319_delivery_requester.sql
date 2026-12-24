-- brewmdm-migration: 319
-- from-digest: 708f7a427e7ee2639ee1f13094e6ec238936219103c6eb2caa03d4aac53b753b
-- to-digest: a0c32d2d57b233303738bb12a528f4d02d8c6cee767cc18fcc78c6ac01b40d36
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
-- The previous server sends queued or offered targets. Use its failed
-- terminal state even for a request closed before its first offer.
ALTER TABLE public.tap_operation_targets
    ADD COLUMN closed_reason text,
    DROP CONSTRAINT tap_operation_targets_check2,
    ADD CONSTRAINT tap_target_attempt CHECK (
        (state = 'queued' OR closed_reason IS NOT NULL) = (current_delivery_attempt_id IS NULL)
    ) NOT VALID,
    ADD CONSTRAINT tap_target_closed_reason CHECK (
        closed_reason IS NULL OR (closed_reason = 'requester-ended' AND state = 'failed')
    ) NOT VALID;
GRANT UPDATE (closed_reason) ON public.tap_operation_targets TO brewmdm_app;
ALTER TABLE public.operation_targets ADD COLUMN requires_software_manage boolean;

-- Bind delivery to the admitted credential use, as for MDM and script work.
ALTER TABLE public.command_invocations ADD COLUMN agent_use_id uuid REFERENCES public.api_token_audit_events(id);
ALTER TABLE public.operation_targets ADD COLUMN agent_use_id uuid REFERENCES public.api_token_audit_events(id);
ALTER TABLE public.tap_operations ADD COLUMN agent_use_id uuid REFERENCES public.api_token_audit_events(id);

-- The first notice of an irreversible enable still belongs to the server
-- if the person's command closes before the device learns about it.
ALTER TABLE public.mdm_automatic_declarative_sync_coverage ADD COLUMN first_enable boolean;

-- Delayed work retains its own requester. A manual retry can be requested
-- by someone other than the person who first uploaded the profile.
ALTER TABLE public.mdm_profile_route_actions
    ADD COLUMN retry_requested_by uuid REFERENCES public.users(id),
    ADD COLUMN retry_agent_use_id uuid REFERENCES public.api_token_audit_events(id);
GRANT UPDATE (retry_requested_by, retry_agent_use_id) ON public.mdm_profile_route_actions TO brewmdm_app;
ALTER TABLE public.mdm_package_catalogue_mac_requests
    ADD COLUMN requested_by_user_id uuid REFERENCES public.users(id);
