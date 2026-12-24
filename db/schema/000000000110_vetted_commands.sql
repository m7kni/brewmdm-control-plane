-- Saved checks select only the existing closed read-only command vocabulary.
-- They are definitions and run provenance, never a second command transport.
CREATE TABLE vetted_commands (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 160),
    description text NOT NULL CHECK (length(description) <= 2000),
    subcommand text NOT NULL CHECK (subcommand IN ('config', 'doctor', 'info', 'leaves', 'list', 'outdated', 'search', 'services', 'deps', 'uses')),
    target jsonb,
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    archived_at timestamptz,
    UNIQUE (name),
    CHECK ((subcommand IN ('info', 'deps', 'uses')) = (target IS NOT NULL))
);

CREATE TABLE vetted_command_default_targets (
    vetted_command_id uuid NOT NULL REFERENCES vetted_commands (id),
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id),
    PRIMARY KEY (vetted_command_id, endpoint_id)
);

CREATE TABLE vetted_command_runs (
    id uuid PRIMARY KEY,
    vetted_command_id uuid NOT NULL REFERENCES vetted_commands (id),
    command_invocation_id uuid NOT NULL UNIQUE REFERENCES command_invocations (id),
    created_at timestamptz NOT NULL
);

-- A schedule remains owned and materialized by the existing schedule service.
-- This association records that its already-authoritative window is the review
-- cadence for a saved read-only check; it does not create another scheduler or
-- execution transport.
CREATE TABLE vetted_command_schedule_associations (
    vetted_command_id uuid NOT NULL REFERENCES vetted_commands (id),
    schedule_id uuid NOT NULL REFERENCES operation_schedules (id),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (vetted_command_id, schedule_id)
);

-- Terminal runner receipts are copied into the saved-check domain by the
-- existing command receipt tables. This gives saved checks independently
-- retained comparison evidence without changing command execution.
CREATE TABLE vetted_command_results (
    run_id uuid NOT NULL REFERENCES vetted_command_runs (id) ON DELETE CASCADE,
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id),
    outcome text NOT NULL CHECK (outcome IN ('passed', 'failed', 'unreachable')),
    exit_status bigint CHECK (exit_status >= 0),
    recorded_at timestamptz NOT NULL,
    PRIMARY KEY (run_id, endpoint_id),
    CHECK ((outcome = 'unreachable') = (exit_status IS NULL))
);

CREATE OR REPLACE FUNCTION record_vetted_command_result()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    INSERT INTO vetted_command_results(run_id,endpoint_id,outcome,exit_status,recorded_at)
    SELECT run.id, NEW.endpoint_id,
        CASE WHEN TG_TABLE_NAME = 'command_results' AND (to_jsonb(NEW)->>'exit_status')::bigint = 0 THEN 'passed'
             WHEN TG_TABLE_NAME = 'command_results' THEN 'failed' ELSE 'unreachable' END,
        CASE WHEN TG_TABLE_NAME = 'command_results' THEN (to_jsonb(NEW)->>'exit_status')::bigint ELSE NULL END,
        clock_timestamp()
    FROM vetted_command_runs run
    WHERE run.command_invocation_id = NEW.invocation_id
    ON CONFLICT (run_id,endpoint_id) DO NOTHING;
    RETURN NEW;
END;
$$;
CREATE TRIGGER vetted_command_result_receipt AFTER INSERT ON command_results FOR EACH ROW EXECUTE FUNCTION record_vetted_command_result();
CREATE TRIGGER vetted_command_failure_receipt AFTER INSERT ON command_failure_receipts FOR EACH ROW EXECUTE FUNCTION record_vetted_command_result();

-- Copy the deployed runtime selection once. This policy is deliberately
-- independent afterwards, so a later general history policy edit cannot
-- shorten saved-check comparison evidence.
CREATE TABLE vetted_command_result_retention (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    retention_days bigint NOT NULL CHECK (retention_days >= 0),
    updated_at timestamptz NOT NULL
);
INSERT INTO vetted_command_result_retention (id, retention_days, updated_at)
SELECT singleton, history_retention_days, updated_at FROM retention_runtime_policy WHERE singleton;

CREATE INDEX vetted_command_runs_check_created_idx ON vetted_command_runs (vetted_command_id, created_at DESC);
CREATE INDEX vetted_command_results_run_idx ON vetted_command_results (run_id, endpoint_id);

CREATE OR REPLACE FUNCTION sweep_vetted_command_runs(cutoff timestamptz, batch_size bigint)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE affected bigint;
BEGIN
    IF cutoff IS NULL OR batch_size IS NULL OR batch_size <= 0 THEN RAISE EXCEPTION 'invalid vetted command retention sweep input'; END IF;
    WITH candidates AS (SELECT id FROM vetted_command_runs WHERE created_at < cutoff ORDER BY created_at,id LIMIT batch_size FOR UPDATE SKIP LOCKED), deleted AS (DELETE FROM vetted_command_runs run USING candidates WHERE run.id=candidates.id RETURNING 1) SELECT count(*) INTO affected FROM deleted;
    RETURN affected;
END;
$$;

REVOKE ALL ON vetted_commands, vetted_command_default_targets, vetted_command_runs, vetted_command_schedule_associations, vetted_command_results, vetted_command_result_retention FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (archived_at) ON vetted_commands TO brewmdm_app;
GRANT SELECT, INSERT ON vetted_command_default_targets, vetted_command_runs, vetted_command_schedule_associations, vetted_command_results TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE (retention_days, updated_at) ON vetted_command_result_retention TO brewmdm_app;
GRANT EXECUTE ON FUNCTION sweep_vetted_command_runs(timestamptz, bigint) TO brewmdm_app;
