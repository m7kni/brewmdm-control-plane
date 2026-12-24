-- #4845: the team that signed the installed copy of the app, as the Mac read it with
-- its latest sample. Empty when the Mac named no team: an unsigned app, a signature
-- that it could not read, or an agent that does not send it.
ALTER TABLE public.mdm_app_reporting
    ADD COLUMN installed_team text
        CONSTRAINT mdm_app_reporting_installed_team_check CHECK (installed_team COLLATE "C" ~ '^[A-Z0-9]{10}$'),
    ADD CONSTRAINT mdm_app_reporting_installed_team_sample_check CHECK (installed_team IS NULL OR sampled_at IS NOT NULL);
