-- Run history groups everyone who asked for the same run. Both the
-- script page and the device page read it, including closed requests.
CREATE INDEX managed_script_requests_by_script ON public.managed_script_run_requests
    (script_id, device_id, script_revision, expires_at) WHERE origin = 'run-now';
CREATE INDEX managed_script_requests_by_device ON public.managed_script_run_requests
    (device_id, completed_at DESC) WHERE origin = 'run-now';
