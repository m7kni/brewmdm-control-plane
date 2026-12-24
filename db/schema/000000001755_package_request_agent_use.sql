-- A package request from an agent credential names the use that made or approved
-- it, so that a request which waits for a script can check the credential again
-- before anything goes to the Mac. credential-ended is a request that stopped there.
ALTER TABLE public.mdm_package_catalogue_mac_requests
    ADD COLUMN agent_use_id uuid REFERENCES public.api_token_audit_events (id),
    DROP CONSTRAINT mdm_package_catalogue_mac_requests_closed_reason_check,
    ADD CONSTRAINT mdm_package_catalogue_mac_requests_closed_reason_check
    CHECK (closed_reason IN ('done', 'script-failed', 'not-installed', 'still-installed', 'changed', 'expired', 'credential-ended'));
