CREATE TABLE homebrew_inventory_evidence_descriptors (
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    evidence_digest bytea NOT NULL CHECK (octet_length(evidence_digest) > 0),
    codec text NOT NULL CHECK (codec = 'gzip'),
    raw_byte_length bigint NOT NULL CHECK (raw_byte_length > 0),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (device_id, evidence_digest)
);

CREATE TABLE homebrew_inventory_evidence_payloads (
    device_id uuid NOT NULL,
    evidence_digest bytea NOT NULL,
    compressed_payload bytea NOT NULL CHECK (octet_length(compressed_payload) > 0),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (device_id, evidence_digest),
    FOREIGN KEY (device_id, evidence_digest)
        REFERENCES homebrew_inventory_evidence_descriptors (device_id, evidence_digest)
);

CREATE TABLE homebrew_inventory_observations (
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    observation_id uuid NOT NULL,
    collected_at timestamptz NOT NULL,
    accepted_at timestamptz NOT NULL,
    last_seen_collected_at timestamptz NOT NULL,
    last_seen_accepted_at timestamptz NOT NULL,
    agent_version text NOT NULL CHECK (agent_version <> ''),
    homebrew_version text NOT NULL CHECK (homebrew_version <> ''),
    workbrew_version text,
    content_hash text NOT NULL CHECK (content_hash <> ''),
    evidence_digest bytea NOT NULL,
    became_current boolean NOT NULL,
    projection_outcome text NOT NULL CHECK (projection_outcome IN ('baseline', 'advanced-changed', 'advanced-unchanged', 'out-of-order')),
    package_changes_complete boolean NOT NULL DEFAULT true,
    PRIMARY KEY (device_id, observation_id),
    UNIQUE (device_id, collected_at),
    FOREIGN KEY (device_id, evidence_digest)
        REFERENCES homebrew_inventory_evidence_descriptors (device_id, evidence_digest),
    CHECK (became_current = (projection_outcome <> 'out-of-order')),
    CHECK (last_seen_collected_at >= collected_at),
    CHECK (last_seen_accepted_at >= accepted_at)
);

CREATE INDEX homebrew_inventory_observations_evidence_retention_idx
    ON homebrew_inventory_observations (device_id, evidence_digest, accepted_at, observation_id);
CREATE INDEX homebrew_inventory_observations_history_idx
    ON homebrew_inventory_observations (device_id, accepted_at, observation_id);

CREATE TABLE device_homebrew_inventory_heads (
    device_id uuid PRIMARY KEY REFERENCES managed_endpoints (id),
    observation_id uuid NOT NULL,
    history_observation_id uuid NOT NULL,
    collected_at timestamptz NOT NULL,
    content_hash text NOT NULL CHECK (content_hash <> ''),
    catalogue_metadata jsonb NOT NULL CHECK (jsonb_typeof(catalogue_metadata) = 'array'),
    accepted_at timestamptz NOT NULL,
    FOREIGN KEY (device_id, observation_id)
        REFERENCES homebrew_inventory_observations (device_id, observation_id),
    FOREIGN KEY (device_id, history_observation_id)
        REFERENCES homebrew_inventory_observations (device_id, observation_id)
);

CREATE TABLE device_homebrew_inventory_current_packages (
    device_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('formula', 'cask')),
    tap_key text NOT NULL,
    token text NOT NULL CHECK (token <> ''),
    observation_id uuid NOT NULL,
    first_observed_at timestamptz NOT NULL,
    facts jsonb NOT NULL CHECK (jsonb_typeof(facts) = 'object'),
    PRIMARY KEY (device_id, kind, tap_key, token),
    FOREIGN KEY (device_id, observation_id)
        REFERENCES homebrew_inventory_observations (device_id, observation_id)
);

CREATE TABLE device_homebrew_inventory_package_changes (
    device_id uuid NOT NULL,
    after_observation_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('formula', 'cask')),
    tap_key text NOT NULL,
    token text NOT NULL CHECK (token <> ''),
    change_kind text NOT NULL CHECK (change_kind IN ('added', 'removed', 'changed')),
    before_observation_id uuid,
    after_facts jsonb,
    before_facts jsonb,
    PRIMARY KEY (device_id, after_observation_id, kind, tap_key, token),
    FOREIGN KEY (device_id, after_observation_id)
        REFERENCES homebrew_inventory_observations (device_id, observation_id),
    FOREIGN KEY (device_id, before_observation_id)
        REFERENCES homebrew_inventory_observations (device_id, observation_id),
    CHECK (
        (change_kind = 'added' AND before_observation_id IS NULL AND before_facts IS NULL AND after_facts IS NOT NULL)
        OR (change_kind = 'removed' AND before_observation_id IS NOT NULL AND before_facts IS NOT NULL AND after_facts IS NULL)
        OR (change_kind = 'changed' AND before_observation_id IS NOT NULL AND before_facts IS NOT NULL AND after_facts IS NOT NULL)
    ),
    CHECK (before_facts IS NULL OR jsonb_typeof(before_facts) = 'object'),
    CHECK (after_facts IS NULL OR jsonb_typeof(after_facts) = 'object')
);

CREATE INDEX device_homebrew_inventory_current_package_lookup_idx
    ON device_homebrew_inventory_current_packages (kind, tap_key, token, first_observed_at, device_id);
CREATE INDEX device_homebrew_inventory_package_change_lookup_idx
    ON device_homebrew_inventory_package_changes (kind, tap_key, token, after_observation_id, device_id);

REVOKE ALL ON homebrew_inventory_evidence_descriptors, homebrew_inventory_evidence_payloads,
    homebrew_inventory_observations, device_homebrew_inventory_heads,
    device_homebrew_inventory_current_packages, device_homebrew_inventory_package_changes FROM PUBLIC;
GRANT SELECT, INSERT ON homebrew_inventory_evidence_descriptors, homebrew_inventory_evidence_payloads,
    homebrew_inventory_observations, device_homebrew_inventory_package_changes TO brewmdm_app;
GRANT UPDATE (last_seen_collected_at, last_seen_accepted_at, package_changes_complete) ON homebrew_inventory_observations TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE ON device_homebrew_inventory_heads TO brewmdm_app;
GRANT SELECT, INSERT, DELETE ON device_homebrew_inventory_current_packages TO brewmdm_app;
GRANT UPDATE (observation_id, facts) ON device_homebrew_inventory_current_packages TO brewmdm_app;
