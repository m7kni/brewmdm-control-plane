-- The global admission check counts starts in the last window while holding
-- the server-wide lock. Completed ceremonies still count towards the limit.
CREATE INDEX mdm_account_driven_ceremonies_created_at_idx
    ON public.mdm_account_driven_ceremonies (created_at);
