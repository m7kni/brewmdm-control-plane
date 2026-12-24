-- A reason records how the queue entry closed. Requests completed before
-- this change have no recorded reason. Only Run now has a requester.
ALTER TABLE public.managed_script_run_requests
    ADD COLUMN closed_reason text CHECK (closed_reason IN ('answered', 'approval-ended', 'archived', 'requester-ended')),
    ADD COLUMN agent_use_id uuid REFERENCES public.api_token_audit_events (id),
    ADD CONSTRAINT managed_script_request_closure CHECK (closed_reason IS NULL OR completed_at IS NOT NULL),
    ADD CONSTRAINT managed_script_request_agent CHECK (agent_use_id IS NULL OR origin = 'run-now');
GRANT UPDATE (closed_reason) ON public.managed_script_run_requests TO brewmdm_app;
