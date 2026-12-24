-- Dependency observations retain both Homebrew edge families.  The current
-- projection is deliberately keyed by the endpoint observation that produced it.
CREATE TABLE homebrew_dependency_edge_observations (
    device_id uuid NOT NULL REFERENCES managed_endpoints(id),
    observation_id uuid NOT NULL,
    collected_at timestamptz NOT NULL,
    accepted_at timestamptz NOT NULL,
    content_digest bytea NOT NULL CHECK (octet_length(content_digest) = 32),
    became_current boolean NOT NULL,
    PRIMARY KEY (device_id, observation_id),
    UNIQUE (device_id, collected_at, content_digest)
);

CREATE TABLE device_homebrew_dependency_edge_heads (
    device_id uuid PRIMARY KEY REFERENCES managed_endpoints(id),
    observation_id uuid NOT NULL,
    collected_at timestamptz NOT NULL,
    accepted_at timestamptz NOT NULL,
    FOREIGN KEY (device_id, observation_id) REFERENCES homebrew_dependency_edge_observations(device_id, observation_id)
);

CREATE TABLE device_homebrew_dependency_edge_current (
    device_id uuid NOT NULL REFERENCES managed_endpoints(id),
    observation_id uuid NOT NULL,
    family text NOT NULL CHECK (family IN ('declared', 'installed')),
    dependent_tap_key text NOT NULL,
    dependent_token text NOT NULL CHECK (dependent_token <> ''),
    dependency_tap_key text NOT NULL,
    dependency_token text NOT NULL CHECK (dependency_token <> ''),
    PRIMARY KEY (device_id, family, dependent_tap_key, dependent_token, dependency_tap_key, dependency_token),
    FOREIGN KEY (device_id, observation_id) REFERENCES homebrew_dependency_edge_observations(device_id, observation_id)
);

CREATE INDEX device_homebrew_dependency_edge_current_dependency_idx
    ON device_homebrew_dependency_edge_current (family, dependency_tap_key, dependency_token);

REVOKE ALL ON homebrew_dependency_edge_observations, device_homebrew_dependency_edge_heads, device_homebrew_dependency_edge_current FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON homebrew_dependency_edge_observations, device_homebrew_dependency_edge_heads, device_homebrew_dependency_edge_current TO brewmdm_app;
