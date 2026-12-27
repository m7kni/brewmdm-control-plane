-- brewmdm-migration: 324
-- from-digest: 4d7b088943039dfe15f4e569bc30df82204b3b3606b70907611fe6b9055bdd06
-- to-digest: 3b9e07933d5098310b73d63e3016bf82d655f68d5a1cf87ced81795cfa2873b1
-- Pin a policy revision to one approval, not just to a library item. Its
-- requester is the revision author. A credential use must travel with it.
ALTER TABLE public.managed_script_assignments
    ADD CONSTRAINT managed_script_assignment_revision_key UNIQUE (id, script_id, approved_revision);

CREATE TABLE public.posture_script_actions (
    policy_id uuid NOT NULL,
    revision integer NOT NULL,
    script_id uuid NOT NULL,
    script_revision bigint NOT NULL,
    approval_assignment_id uuid NOT NULL,
    agent_use_id uuid REFERENCES public.api_token_audit_events (id),
    retry_cap smallint NOT NULL CHECK (retry_cap BETWEEN 0 AND 5),
    PRIMARY KEY (policy_id, revision),
    FOREIGN KEY (policy_id, revision) REFERENCES public.compliance_check_policy_revisions (policy_id, revision),
    FOREIGN KEY (approval_assignment_id, script_id, script_revision)
        REFERENCES public.managed_script_assignments (id, script_id, approved_revision)
);
REVOKE ALL ON public.posture_script_actions FROM PUBLIC;
GRANT SELECT, INSERT ON public.posture_script_actions TO brewmdm_app;

-- Attempt zero is the failure episode. Keep its open marker even after the
-- request is answered or retries are exhausted, until the check recovers or
-- the action ends. No separate history of observations or script output.
ALTER TABLE public.managed_script_run_requests
    ADD COLUMN starts_at timestamptz,
    ADD COLUMN remediation_policy_id uuid,
    ADD COLUMN remediation_revision integer,
    ADD COLUMN episode_id uuid REFERENCES public.managed_script_run_requests (id),
    ADD COLUMN attempt smallint,
    ADD COLUMN episode_ended_at timestamptz,
    DROP CONSTRAINT managed_script_run_requests_closed_reason_check,
    ADD CONSTRAINT managed_script_run_requests_closed_reason_check CHECK (
        closed_reason IN ('answered', 'approval-ended', 'archived', 'requester-ended', 'scope-ended', 'expired')
        OR (closed_reason = 'cancelled' AND starts_at IS NOT NULL)),
    ADD CONSTRAINT managed_script_scheduled_start CHECK (starts_at IS NULL OR
        (origin = 'run-now' AND isfinite(starts_at) AND requested_at < starts_at AND starts_at < expires_at)),
    ADD CONSTRAINT managed_script_action FOREIGN KEY (remediation_policy_id, remediation_revision)
        REFERENCES public.posture_script_actions (policy_id, revision),
    ADD CONSTRAINT managed_script_attempt CHECK (
        (num_nonnulls(remediation_policy_id, remediation_revision, episode_id, attempt, episode_ended_at) = 0 OR
        (num_nonnulls(remediation_policy_id, remediation_revision, episode_id, attempt) = 4
            AND starts_at IS NULL AND origin = 'run-now' AND attempt >= 0
            AND (attempt = 0) = (episode_id = id)
            AND (episode_ended_at IS NULL OR (attempt = 0 AND isfinite(episode_ended_at) AND episode_ended_at >= requested_at)))) IS TRUE);
GRANT UPDATE (episode_ended_at) ON public.managed_script_run_requests TO brewmdm_app;

CREATE INDEX managed_script_schedules_pending ON public.managed_script_run_requests (script_id, starts_at, id)
    WHERE starts_at IS NOT NULL AND completed_at IS NULL;
CREATE UNIQUE INDEX managed_script_open_episode ON public.managed_script_run_requests
    (remediation_policy_id, remediation_revision, device_id) WHERE attempt = 0 AND episode_ended_at IS NULL;
CREATE UNIQUE INDEX managed_script_episode_attempt ON public.managed_script_run_requests (episode_id, attempt)
    WHERE episode_id IS NOT NULL;

-- This guards provenance, not delivery authority. The writer still checks
-- scope, approval, posture and the failed result under lock before each run.
CREATE FUNCTION public.guard_posture_script_attempt() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF OLD.episode_ended_at IS NOT NULL AND NEW.episode_ended_at IS DISTINCT FROM OLD.episode_ended_at THEN
            RAISE EXCEPTION 'script episode already ended' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
    IF NOT EXISTS (
        SELECT FROM public.posture_script_actions a
        JOIN public.compliance_check_policy_revisions r USING (policy_id, revision)
        JOIN public.compliance_check_policies p ON p.id = a.policy_id AND p.current_revision = a.revision
        JOIN public.managed_script_assignments s ON s.id = a.approval_assignment_id
        WHERE a.policy_id = NEW.remediation_policy_id AND a.revision = NEW.remediation_revision
            AND p.platform = 'macos' AND p.retired_at IS NULL AND NOT r.retired AND s.removed_at IS NULL
            AND a.script_id = NEW.script_id AND a.script_revision = NEW.script_revision
            AND r.changed_by_user_id = NEW.requested_by_user_id AND a.agent_use_id IS NOT DISTINCT FROM NEW.agent_use_id
            AND NEW.attempt <= a.retry_cap
    ) OR NEW.episode_ended_at IS NOT NULL THEN
        RAISE EXCEPTION 'script attempt does not match action' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.attempt > 0 AND NOT EXISTS (
        SELECT FROM public.managed_script_run_requests first_run
        JOIN public.managed_script_run_requests prior ON prior.episode_id = first_run.id AND prior.attempt = NEW.attempt - 1
        WHERE first_run.id = NEW.episode_id AND first_run.attempt = 0 AND first_run.episode_ended_at IS NULL
            AND first_run.device_id = NEW.device_id AND first_run.remediation_policy_id = NEW.remediation_policy_id
            AND first_run.remediation_revision = NEW.remediation_revision AND prior.closed_reason = 'answered'
        FOR SHARE OF first_run, prior
    ) THEN
        RAISE EXCEPTION 'script retry outside failure episode' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION public.guard_posture_script_attempt() FROM PUBLIC;
CREATE TRIGGER managed_script_attempt_insert BEFORE INSERT ON public.managed_script_run_requests
    FOR EACH ROW WHEN (NEW.episode_id IS NOT NULL) EXECUTE FUNCTION public.guard_posture_script_attempt();
CREATE TRIGGER managed_script_episode_close BEFORE UPDATE OF episode_ended_at ON public.managed_script_run_requests
    FOR EACH ROW EXECUTE FUNCTION public.guard_posture_script_attempt();
