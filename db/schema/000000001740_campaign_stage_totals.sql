-- #4806: running totals for each stage, so that a finished device adds one to a
-- number instead of counting the whole stage again. An open target is queued,
-- offered, acknowledged or running. A cancelled one is neither open nor finished.
ALTER TABLE operation_campaign_stages
    ADD COLUMN open_targets bigint NOT NULL DEFAULT 0,
    ADD COLUMN finished_targets bigint NOT NULL DEFAULT 0,
    ADD COLUMN failed_targets bigint NOT NULL DEFAULT 0,
    ADD CONSTRAINT operation_campaign_stages_totals_check
    CHECK (open_targets >= 0 AND failed_targets >= 0 AND finished_targets >= failed_targets);
GRANT UPDATE (open_targets, finished_targets, failed_targets) ON operation_campaign_stages TO brewmdm_app;

-- A child operation joins its stage with its targets already stored.
CREATE FUNCTION add_operation_campaign_child_totals() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE public.operation_campaign_stages AS stage
       SET open_targets = stage.open_targets + child.open,
           finished_targets = stage.finished_targets + child.finished,
           failed_targets = stage.failed_targets + child.failed
      FROM (
          SELECT count(*) FILTER (WHERE state IN ('queued', 'offered', 'acknowledged', 'running')) AS open,
                 count(*) FILTER (WHERE state IN ('succeeded', 'failed', 'expired', 'target-authority-revoked')) AS finished,
                 count(*) FILTER (WHERE state IN ('failed', 'expired', 'target-authority-revoked')) AS failed
            FROM public.operation_targets
           WHERE operation_id = NEW.operation_id
      ) AS child
     WHERE stage.campaign_id = NEW.campaign_id AND stage.stage_number = NEW.stage_number;
    RETURN NEW;
END;
$$;
CREATE TRIGGER operation_campaign_child_totals AFTER INSERT ON operation_campaign_children
    FOR EACH ROW EXECUTE FUNCTION add_operation_campaign_child_totals();

-- As in 85, with the totals in place of the counts. The campaign row is locked
-- first, as before, so two devices that finish together take turns.
CREATE OR REPLACE FUNCTION reconcile_operation_campaign_after_target_terminal()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    open_states constant text[] := ARRAY['queued', 'offered', 'acknowledged', 'running'];
    failed_states constant text[] := ARRAY['failed', 'expired', 'target-authority-revoked'];
    finished_states constant text[] := failed_states || 'succeeded'::text;
    owning_campaign uuid;
    owning_stage bigint;
    campaign_state text;
    campaign_current_stage bigint;
    campaign_stage_count bigint;
    halt_ratio bigint;
    ratio_denominator bigint;
    failure_count bigint;
    eligible_terminal_count bigint;
    active_count bigint;
BEGIN
    IF OLD.state = NEW.state OR (OLD.state = ANY (open_states) AND NEW.state = ANY (open_states)) THEN
        RETURN NEW;
    END IF;

    SELECT child.campaign_id, child.stage_number
      INTO owning_campaign, owning_stage
      FROM public.operation_campaign_children AS child
     WHERE child.operation_id = NEW.operation_id;
    IF NOT FOUND THEN
        RETURN NEW;
    END IF;

    SELECT state, current_stage, stage_count,
           automatic_halt_failure_ratio_basis_points,
           staged_ratio_basis_points_denominator
      INTO campaign_state, campaign_current_stage, campaign_stage_count,
           halt_ratio, ratio_denominator
      FROM public.operation_campaigns
     WHERE id = owning_campaign
     FOR UPDATE;

    UPDATE public.operation_campaign_stages
       SET open_targets = open_targets
               + (NEW.state = ANY (open_states))::integer - (OLD.state = ANY (open_states))::integer,
           finished_targets = finished_targets
               + (NEW.state = ANY (finished_states))::integer - (OLD.state = ANY (finished_states))::integer,
           failed_targets = failed_targets
               + (NEW.state = ANY (failed_states))::integer - (OLD.state = ANY (failed_states))::integer
     WHERE campaign_id = owning_campaign AND stage_number = owning_stage
    RETURNING failed_targets, finished_targets, open_targets
      INTO failure_count, eligible_terminal_count, active_count;

    IF NEW.state = ANY (open_states) OR campaign_state <> 'active' OR owning_stage <> campaign_current_stage THEN
        RETURN NEW;
    END IF;

    IF eligible_terminal_count > 0
       AND failure_count * ratio_denominator >= eligible_terminal_count * halt_ratio THEN
        UPDATE public.operation_campaigns
           SET state = 'halted', updated_at = clock_timestamp()
         WHERE id = owning_campaign AND state = 'active';
    ELSIF active_count = 0 THEN
        UPDATE public.operation_campaigns
           SET state = CASE
                   WHEN campaign_current_stage = campaign_stage_count THEN 'completed'
                   ELSE 'awaiting-promotion'
               END,
               updated_at = clock_timestamp()
         WHERE id = owning_campaign AND state = 'active';
    END IF;
    RETURN NEW;
END;
$$;
