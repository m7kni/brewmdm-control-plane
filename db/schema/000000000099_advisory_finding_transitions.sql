-- Finding transitions are audit-grade derived facts. They outlive the mutable
-- current assessment snapshots and are append-only for the application role.
CREATE TABLE advisory_finding_transitions (
    transition_sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    refresh_id uuid NOT NULL REFERENCES advisory_refreshes (id),
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    kind text NOT NULL CHECK (kind IN ('formula', 'cask')),
    tap_key text NOT NULL,
    token text NOT NULL CHECK (token <> ''),
    advisory_id text NOT NULL CHECK (advisory_id <> ''),
    transition_kind text NOT NULL CHECK (transition_kind IN ('detected', 'resolved')),
    resolution_reason text CHECK (resolution_reason IN ('uninstalled', 'no_longer_reported')),
    installed_versions jsonb NOT NULL CHECK (jsonb_typeof(installed_versions) = 'array' AND jsonb_array_length(installed_versions) > 0),
    occurred_at timestamptz NOT NULL,
    UNIQUE (refresh_id, device_id, kind, tap_key, token, advisory_id, transition_kind),
    CHECK (
        (transition_kind = 'detected' AND resolution_reason IS NULL)
        OR (transition_kind = 'resolved' AND resolution_reason IS NOT NULL)
    )
);

CREATE INDEX advisory_finding_transitions_timeline_idx
    ON advisory_finding_transitions (kind, tap_key, token, occurred_at DESC, transition_sequence DESC);
CREATE INDEX advisory_finding_transitions_open_state_idx
    ON advisory_finding_transitions (device_id, kind, tap_key, token, advisory_id, transition_sequence DESC);

REVOKE ALL ON advisory_finding_transitions FROM PUBLIC;
GRANT SELECT, INSERT ON advisory_finding_transitions TO brewmdm_app;
GRANT USAGE, SELECT ON SEQUENCE advisory_finding_transitions_transition_sequence_seq TO brewmdm_app;
