-- brewmdm-migration: 056
-- from-digest: e77c79b7988654b53cd2889710233f6602ee3eaa4e13edb2bd9e763ecae5bca7
-- to-digest: fb8adc3e65b8842d487a43a024af81f436096516f6e4642e3a0b9a4f7c1d8d7f
-- Server-local evidence only. Neither a successful operation nor an omitted
-- policy window is authority to adopt or assert installation causality.
-- Deliberately no foreign keys to retention-deletable operations/observations.
CREATE TABLE homebrew_package_operation_evidence (
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    operation_id uuid NOT NULL,
    delivery_attempt_id uuid NOT NULL,
    command_kind text NOT NULL CHECK (command_kind IN ('homebrew-install', 'homebrew-upgrade', 'homebrew-uninstall')),
    package_kind text NOT NULL CHECK (package_kind IN ('formula', 'cask')),
    package_identity text NOT NULL CHECK (package_identity <> ''),
    result_digest bytea NOT NULL CHECK (octet_length(result_digest) = 32),
    containment_report_digest bytea NOT NULL CHECK (octet_length(containment_report_digest) = 32),
    pre_state_digest text NOT NULL CHECK (pre_state_digest <> ''),
    post_state_digest text,
    accepted_at timestamptz NOT NULL,
    PRIMARY KEY (device_id, operation_id)
);

CREATE TABLE homebrew_package_inventory_witnesses (
    id uuid PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    kind text NOT NULL CHECK (kind IN ('formula', 'cask')),
    tap_key text NOT NULL,
    token text NOT NULL CHECK (token <> ''),
    incarnation_id uuid NOT NULL,
    version_window_id uuid NOT NULL,
    transition_kind text NOT NULL CHECK (transition_kind IN ('first-witness', 'reappeared', 'version-changed', 'removed')),
    observation_id uuid NOT NULL,
    collected_at timestamptz NOT NULL,
    facts_observation_id uuid NOT NULL,
    facts_collected_at timestamptz NOT NULL,
    versions jsonb NOT NULL CHECK (jsonb_typeof(versions) = 'array'),
    facts jsonb NOT NULL CHECK (jsonb_typeof(facts) = 'object'),
    provenance jsonb NOT NULL CHECK (jsonb_typeof(provenance) = 'object'),
    UNIQUE (device_id, kind, tap_key, token, incarnation_id, version_window_id, id),
    UNIQUE (device_id, kind, tap_key, token, observation_id),
    CHECK ((transition_kind = 'removed') = (jsonb_array_length(versions) = 0))
);

CREATE TABLE homebrew_package_incarnations (
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    kind text NOT NULL CHECK (kind IN ('formula', 'cask')),
    tap_key text NOT NULL,
    token text NOT NULL CHECK (token <> ''),
    incarnation_id uuid NOT NULL,
    version_window_id uuid NOT NULL,
    present boolean NOT NULL,
    observation_id uuid NOT NULL,
    collected_at timestamptz NOT NULL,
    facts_observation_id uuid NOT NULL,
    facts_collected_at timestamptz NOT NULL,
    versions jsonb NOT NULL CHECK (jsonb_typeof(versions) = 'array'),
    facts jsonb NOT NULL CHECK (jsonb_typeof(facts) = 'object'),
    provenance jsonb NOT NULL CHECK (jsonb_typeof(provenance) = 'object'),
    witness_id uuid NOT NULL,
    PRIMARY KEY (device_id, kind, tap_key, token),
    FOREIGN KEY (device_id, kind, tap_key, token, incarnation_id, version_window_id, witness_id)
        REFERENCES homebrew_package_inventory_witnesses (device_id, kind, tap_key, token, incarnation_id, version_window_id, id),
    CHECK (present = (jsonb_array_length(versions) > 0))
);

CREATE TABLE homebrew_package_source_decisions (
    id uuid PRIMARY KEY,
    device_id uuid NOT NULL,
    kind text NOT NULL,
    tap_key text NOT NULL,
    token text NOT NULL,
    observation_id uuid NOT NULL,
    collected_at timestamptz NOT NULL,
    decided_at timestamptz NOT NULL,
    incarnation_id uuid NOT NULL,
    version_window_id uuid NOT NULL,
    witness_id uuid NOT NULL,
    facts_observation_id uuid NOT NULL,
    facts_collected_at timestamptz NOT NULL,
    versions jsonb NOT NULL CHECK (jsonb_typeof(versions) = 'array' AND jsonb_array_length(versions) > 0),
    facts jsonb NOT NULL CHECK (jsonb_typeof(facts) = 'object'),
    provenance jsonb NOT NULL CHECK (jsonb_typeof(provenance) = 'object'),
    -- Positive adoption/installation classification requires a separately
    -- reviewed eligibility authority, not a caller-supplied verdict.
    origin text NOT NULL CHECK (origin = 'unknown'),
    compatibility text NOT NULL CHECK (compatibility = 'unproven'),
    FOREIGN KEY (device_id, kind, tap_key, token, incarnation_id, version_window_id, witness_id)
        REFERENCES homebrew_package_inventory_witnesses (device_id, kind, tap_key, token, incarnation_id, version_window_id, id),
    UNIQUE (device_id, kind, tap_key, token, observation_id)
);

CREATE INDEX homebrew_package_operation_evidence_identity_idx
    ON homebrew_package_operation_evidence (device_id, package_kind, package_identity, accepted_at);
REVOKE ALL ON homebrew_package_operation_evidence, homebrew_package_inventory_witnesses,
    homebrew_package_incarnations, homebrew_package_source_decisions FROM PUBLIC;
GRANT SELECT, INSERT ON homebrew_package_operation_evidence, homebrew_package_inventory_witnesses,
    homebrew_package_incarnations, homebrew_package_source_decisions TO brewmdm_app;
GRANT UPDATE (incarnation_id, version_window_id, present, observation_id, collected_at,
    facts_observation_id, facts_collected_at, versions, facts, provenance, witness_id)
    ON homebrew_package_incarnations TO brewmdm_app;
