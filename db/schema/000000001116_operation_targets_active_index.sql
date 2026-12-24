CREATE INDEX operation_targets_active_state_idx
    ON operation_targets (state, endpoint_id, operation_id)
    WHERE state IN ('queued', 'offered', 'acknowledged', 'running');
