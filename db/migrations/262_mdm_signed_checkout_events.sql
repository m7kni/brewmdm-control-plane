-- brewmdm-migration: 262
-- from-digest: 89cb2d1f3eda7b93be4db5f0dfa817d5e10753d24430fb18f405f25cb67e8deb
-- to-digest: 856e1bf79fd5ba8be2581c6c52f4c2cf090b594da365b7e06b1bffa826a0fc63
-- A signed manual CheckOut belongs to the enrolment that accepted it.
-- Disable flags also come from release and retirement; do not backfill events.
CREATE TABLE public.mdm_signed_checkout_events (
    enrolment_id uuid NOT NULL REFERENCES public.mdm_enrolments(id) ON DELETE CASCADE,
    occurred_at timestamptz NOT NULL,
    PRIMARY KEY (enrolment_id, occurred_at)
);

REVOKE ALL ON public.mdm_signed_checkout_events FROM PUBLIC;
GRANT SELECT, INSERT ON public.mdm_signed_checkout_events TO brewmdm_app;
