-- A signed manual CheckOut belongs to the enrolment that accepted it.
-- Disable flags also come from release and retirement; do not backfill events.
CREATE TABLE public.mdm_signed_checkout_events (
    enrolment_id uuid NOT NULL REFERENCES public.mdm_enrolments(id) ON DELETE CASCADE,
    occurred_at timestamptz NOT NULL,
    PRIMARY KEY (enrolment_id, occurred_at)
);

REVOKE ALL ON public.mdm_signed_checkout_events FROM PUBLIC;
GRANT SELECT, INSERT ON public.mdm_signed_checkout_events TO brewmdm_app;
