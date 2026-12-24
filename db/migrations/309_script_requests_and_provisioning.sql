-- brewmdm-migration: 309
-- from-digest: 650b8ff1b46291974f44e253f5ce650606e88392b751f8b1fdf08a41545c9d76
-- to-digest: 26174a43a4c8bc19ea14329956adf72df9d4fb2ce788216b1eeed2f1d9593b24
-- A reason records how the queue entry closed. Requests completed before
-- this change have no recorded reason. Only Run now has a requester.
ALTER TABLE public.managed_script_run_requests
    ADD COLUMN closed_reason text CHECK (closed_reason IN ('answered', 'approval-ended', 'archived', 'requester-ended')),
    ADD COLUMN agent_use_id uuid REFERENCES public.api_token_audit_events (id),
    ADD CONSTRAINT managed_script_request_closure CHECK (closed_reason IS NULL OR completed_at IS NOT NULL),
    ADD CONSTRAINT managed_script_request_agent CHECK (agent_use_id IS NULL OR origin = 'run-now');
GRANT UPDATE (closed_reason) ON public.managed_script_run_requests TO brewmdm_app;
-- The previous writer recorded the use on the request event, at exactly
-- requested_at. Carry it over for work that can still go to a Mac.
UPDATE public.managed_script_run_requests q
SET agent_use_id = (e.data->>'agentUseId')::uuid
FROM public.audit_events e
WHERE q.origin = 'run-now' AND q.completed_at IS NULL AND q.expires_at > clock_timestamp()
    AND e.event_type = 'managed-script.run-requested' AND e.occurred_at = q.requested_at
    AND e.actor_user_id = q.requested_by_user_id AND e.subject_id = q.script_id
    AND e.data ? 'agentUseId';
-- An outstanding successor still admits only the key the Owner named.
-- The old use records the predecessor device even after recovery closes.
ALTER TABLE public.preauthorized_enrollment_authorizations
    ADD COLUMN repair_of uuid REFERENCES public.preauthorized_enrollment_authorizations (id),
    ADD COLUMN repair_key_fingerprint bytea,
    ADD CONSTRAINT preauthorized_repair_successor CHECK (
        (repair_of IS NULL) = (repair_key_fingerprint IS NULL)
        AND repair_of <> id AND octet_length(repair_key_fingerprint) = 32
    );
CREATE UNIQUE INDEX preauthorized_repair_successor_idx
    ON public.preauthorized_enrollment_authorizations (repair_of) WHERE repair_of IS NOT NULL;
UPDATE public.preauthorized_enrollment_authorizations a
SET repair_of = r.old_authorization_id, repair_key_fingerprint = r.key_fingerprint
FROM public.preauthorized_enrollment_repair_links r
WHERE a.id = r.successor_authorization_id;
-- Run history groups everyone who asked for the same run. Both the
-- script page and the device page read it, including closed requests.
CREATE INDEX managed_script_requests_by_script ON public.managed_script_run_requests
    (script_id, device_id, script_revision, expires_at) WHERE origin = 'run-now';
CREATE INDEX managed_script_requests_by_device ON public.managed_script_run_requests
    (device_id, completed_at DESC) WHERE origin = 'run-now';
-- Seek the next device page in creation order, with the ID breaking ties.
CREATE INDEX managed_endpoints_created_page_idx
    ON managed_endpoints (created_at, id) WHERE platform IS NOT NULL;

-- Match the qualified or tapless package identity used by group rules.
CREATE INDEX inventory_package_identity_device_idx
    ON device_homebrew_inventory_current_packages
    ((CASE WHEN tap_key = '' THEN token ELSE tap_key || '/' || token END), device_id);
-- A proposal is recorded before publishing. The same proposal ID links
-- the new branch and the second event with the pull request number.
INSERT INTO public.audit_event_types (event_type) VALUES ('fleet-config.group.proposal');

ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_git_proposal_check CHECK (
    CASE WHEN event_type <> 'fleet-config.group.proposal' THEN true
    ELSE (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND data->'schemaVersion' = '1'::jsonb
        AND data - ARRAY['schemaVersion','proposalId','target','baseCommit','pullRequest'] = '{}'::jsonb
        AND jsonb_typeof(data->'proposalId') = 'string'
        AND data->>'proposalId' ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
        AND jsonb_typeof(data->'baseCommit') = 'string'
        AND data->>'baseCommit' ~ '^[0-9a-f]{40}$'
        AND data->>'target' IN ('base','preprod','prod')
        AND (NOT data ? 'pullRequest' OR (
            jsonb_typeof(data->'pullRequest') = 'number'
            AND data->>'pullRequest' ~ '^[1-9][0-9]*$'))
    ) IS TRUE END
) NOT VALID;
-- An agent may set the role of a provisioned group. In that case the
-- provisioning ledger records its credential ID. Rotation stays personal.
ALTER TABLE public.scim_provisioning_audit_events
    DROP CONSTRAINT scim_provisioning_audit_events_actor_kind_check,
    ADD CONSTRAINT scim_provisioning_audit_events_actor_kind_check CHECK (
        actor_kind IN ('browser-user', 'scim-credential')
        OR (actor_kind = 'api-token' AND operation = 'mapping.set')
    );
