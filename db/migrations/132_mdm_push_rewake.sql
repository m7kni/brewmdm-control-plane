-- brewmdm-migration: 132
-- from-digest: 14a198f67f14eb8028d7f11ca1e8c49ad500813d42590b0bb8b54d1d5cd48c71
-- to-digest: 79e5dddaf21c4bfea29055a5bac84dc490db4dc473ee203d24eb01c64ef33894

-- Accepted pushes leave discovery state, not a dispatch row. A maintenance
-- sweep promotes a due re-wake into the same queue as normal pushes.
CREATE TABLE mdm_push_rewakes (
    enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    accepted_at timestamptz NOT NULL,
    due_at timestamptz NOT NULL CHECK (due_at > accepted_at),
    delay_hours integer NOT NULL CHECK (delay_hours BETWEEN 1 AND 24)
);
CREATE INDEX mdm_push_rewakes_due_idx ON mdm_push_rewakes(due_at, enrolment_id);
REVOKE ALL ON mdm_push_rewakes FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON mdm_push_rewakes TO brewmdm_app;

ALTER TABLE mdm_push_dispatch ADD COLUMN rewake boolean NOT NULL DEFAULT false;

-- An independent enqueue or token update takes precedence over a slow wake,
-- but still coalesces at the earlier deadline and fences any old claim.
CREATE OR REPLACE FUNCTION mdm_schedule_push(target uuid) RETURNS void
LANGUAGE sql AS $$
    INSERT INTO public.mdm_push_dispatch(enrolment_id, due_at)
    SELECT target, clock_timestamp() + (0.1 + random()) * interval '1 second'
    WHERE EXISTS (
        SELECT 1 FROM public.mdm_enrolments e
        WHERE e.id = target AND e.enabled AND NOT e.checked_out
    ) AND EXISTS (
        SELECT 1 FROM public.mdm_enrolment_queue q
        JOIN public.mdm_commands c ON c.id = q.command_id
        WHERE q.enrolment_id = target AND q.state = 'queued'
          AND c.expires_at > clock_timestamp()
    )
    ON CONFLICT (enrolment_id) DO UPDATE SET
        generation = mdm_push_dispatch.generation + 1,
        due_at = LEAST(mdm_push_dispatch.due_at, EXCLUDED.due_at),
        attempts = 0,
        rewake = false;
$$;
