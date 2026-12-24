-- brewmdm-migration: 319
-- from-digest: 708f7a427e7ee2639ee1f13094e6ec238936219103c6eb2caa03d4aac53b753b
-- to-digest: 2d3a3e25d1dc5ccd879054259c29f01bb3867e503b6e7c20b54c409fe9d3eb47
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

-- A delayed package request retains its requester across script steps.
ALTER TABLE public.mdm_package_catalogue_mac_requests
    ADD COLUMN requested_by_user_id uuid REFERENCES public.users(id);

-- A save or withdrawal is a decision about a revision. The server chooses
-- the delivery route later, when it composes the device's assignments.
INSERT INTO public.audit_event_types (event_type) VALUES ('mdm.profile.assignment-changed');
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_profile_assignment_changed_check CHECK (
    CASE WHEN event_type <> 'mdm.profile.assignment-changed' THEN true
    ELSE (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND data->'schemaVersion' = '1'::jsonb
        AND data - ARRAY['schemaVersion','revision','state'] = '{}'::jsonb
        AND jsonb_typeof(data->'revision') = 'number'
        AND data->>'revision' ~ '^[1-9][0-9]*$'
        AND data->>'state' IN ('claim','retracted')
    ) IS TRUE END
) NOT VALID;
