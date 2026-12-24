-- Device facts are observation history plus one current pointer. The raw
-- protocol document remains the source of truth; extracted columns are not
-- used for authority, admission, policy, or trust decisions.
CREATE TABLE device_fact_observations (
    id uuid PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    collected_at timestamptz NOT NULL,
    accepted_at timestamptz NOT NULL,
    content_digest bytea NOT NULL CHECK (octet_length(content_digest) = 32),
    facts jsonb NOT NULL CHECK (jsonb_typeof(facts) = 'object'),
    UNIQUE (id, device_id),
    UNIQUE (device_id, content_digest),
    UNIQUE (device_id, collected_at)
);

CREATE INDEX device_fact_observations_history_idx
    ON device_fact_observations (device_id, collected_at DESC, id DESC);

CREATE TABLE device_fact_heads (
    device_id uuid PRIMARY KEY REFERENCES managed_endpoints (id),
    observation_id uuid NOT NULL UNIQUE,
    collected_at timestamptz NOT NULL,
    accepted_at timestamptz NOT NULL,
    FOREIGN KEY (observation_id, device_id) REFERENCES device_fact_observations (id, device_id)
);

REVOKE ALL ON device_fact_observations, device_fact_heads FROM PUBLIC;
GRANT SELECT, INSERT ON device_fact_observations TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE ON device_fact_heads TO brewmdm_app;
