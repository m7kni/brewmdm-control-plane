-- brewmdm-migration: 198
-- from-digest: df94c6e43d6be6f08cbaefef04bf46562e390f61a89ca652708e30e4650bc8b4
-- to-digest: 560d988410bb32d9e1a79c43c0bf34542bd4df78122a503b86fd8f7fdbc5d3c3

-- Advisory transition retention (#1742).
-- No historical row is rewritten.
ALTER TABLE advisory_refreshes
    ADD COLUMN transition_retention_protected boolean NOT NULL DEFAULT false;

ALTER TABLE advisory_finding_transitions
    ADD COLUMN first_detection_known boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT advisory_finding_first_detection_check
        CHECK (NOT first_detection_known OR transition_kind = 'detected');

CREATE OR REPLACE FUNCTION sweep_advisory_finding_transitions(cutoff timestamptz, batch_size bigint)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    affected bigint;
BEGIN
    IF cutoff IS NULL OR batch_size IS NULL OR batch_size <= 0 THEN
        RAISE EXCEPTION 'invalid transition retention sweep input';
    END IF;
    -- Prune only the head of each finding's history in this statement. A
    -- resolution cannot disappear ahead of an older detection, even when
    -- that detection is newer by timestamp or locked by another sweep.
    WITH candidates AS (
        SELECT subject.transition_sequence
        FROM advisory_finding_transitions subject
        WHERE subject.occurred_at < cutoff
          AND NOT EXISTS (
              SELECT 1 FROM advisory_finding_transitions earlier
              WHERE (earlier.device_id, earlier.kind, earlier.tap_key, earlier.token, earlier.advisory_id)
                  = (subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id)
                AND earlier.transition_sequence < subject.transition_sequence
          )
          AND (subject.transition_kind = 'resolved' OR EXISTS (
              SELECT 1 FROM advisory_finding_transitions later
              WHERE (later.device_id, later.kind, later.tap_key, later.token, later.advisory_id)
                  = (subject.device_id, subject.kind, subject.tap_key, subject.token, subject.advisory_id)
                AND later.transition_sequence > subject.transition_sequence
          ))
        ORDER BY subject.occurred_at, subject.transition_sequence
        LIMIT batch_size
        FOR UPDATE OF subject SKIP LOCKED
    ), deleted AS (
        DELETE FROM advisory_finding_transitions transition
        USING candidates
        WHERE transition.transition_sequence = candidates.transition_sequence
        RETURNING 1
    ) SELECT count(*) INTO affected FROM deleted;
    RETURN affected;
END;
$$;
