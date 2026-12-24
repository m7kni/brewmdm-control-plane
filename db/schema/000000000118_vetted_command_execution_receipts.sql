-- Saved-check runs are receipts for existing command-runner work. They retain
-- the initiating actor and source so an associated operation window cannot
-- appear to be an on-demand console action.
ALTER TABLE vetted_command_runs
    ADD COLUMN actor_user_id uuid REFERENCES users (id),
    ADD COLUMN trigger text NOT NULL DEFAULT 'on_demand' CHECK (trigger IN ('on_demand', 'scheduled')),
    ADD COLUMN schedule_id uuid REFERENCES operation_schedules (id),
    ADD CONSTRAINT vetted_command_runs_trigger_schedule CHECK (
        (trigger = 'on_demand' AND schedule_id IS NULL) OR
        (trigger = 'scheduled' AND schedule_id IS NOT NULL)
    );

UPDATE vetted_command_runs run
SET actor_user_id = invocation.actor_user_id
FROM command_invocations invocation
WHERE invocation.id = run.command_invocation_id;

ALTER TABLE vetted_command_runs ALTER COLUMN actor_user_id SET NOT NULL;
CREATE UNIQUE INDEX vetted_command_scheduled_receipt_once_idx
    ON vetted_command_runs (vetted_command_id, schedule_id)
    WHERE trigger = 'scheduled';

REVOKE ALL ON vetted_command_runs FROM PUBLIC;
GRANT SELECT, INSERT ON vetted_command_runs TO brewmdm_app;
