-- brewmdm-migration: 128
-- from-digest: fec7571c1b3c2838ad881507a0385ca4f0e06b505be15fe72bd0bc025e321978
-- to-digest: 125ff263651d2e85c2309f05bd0a43a68a657cfa7e04eaff43ada6412421272e

CREATE INDEX operation_targets_active_state_idx
    ON operation_targets (state, endpoint_id, operation_id)
    WHERE state IN ('queued', 'offered', 'acknowledged', 'running');
