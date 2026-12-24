-- brewmdm-migration: 318
-- from-digest: 3962984c2cd708eee01c63d52857ad328c6d33e95c715ccae4866ae72b2249c9
-- to-digest: 708f7a427e7ee2639ee1f13094e6ec238936219103c6eb2caa03d4aac53b753b
-- Count devices, not requests. An enrolment id can survive reauthentication.
CREATE TABLE public.mdm_enrolment_refusals (
    enrolment_id uuid PRIMARY KEY REFERENCES public.mdm_enrolments(id) ON DELETE CASCADE,
    authentication_generation uuid NOT NULL,
    reason text NOT NULL CHECK (reason IN ('certificate','request')),
    repeated boolean NOT NULL DEFAULT false,
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON public.mdm_enrolment_refusals FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.mdm_enrolment_refusals TO brewmdm_app;

-- The device detail and the fleet total must use the same evidence.
CREATE VIEW public.mdm_checkin_warnings WITH (security_invoker = true) AS
SELECT r.enrolment_id, r.reason
FROM public.mdm_enrolment_refusals r
JOIN public.mdm_enrolments e ON e.id = r.enrolment_id
JOIN public.mdm_devices d ON d.device_channel_id = e.device_channel_id
    AND d.authentication_generation = r.authentication_generation
WHERE e.enabled AND NOT e.checked_out
    AND (r.reason <> 'request' OR r.repeated)
    AND NOT EXISTS (SELECT 1 FROM public.mdm_retired_device_channels retired
                    WHERE retired.device_channel_id = e.device_channel_id);
REVOKE ALL ON public.mdm_checkin_warnings FROM PUBLIC;
GRANT SELECT ON public.mdm_checkin_warnings TO brewmdm_app;
