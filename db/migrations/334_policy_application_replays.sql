-- brewmdm-migration: 334
-- from-digest: caea57074184033df33849b90239db1f210dfe08b2b7d8458d8b4d116e810813
-- to-digest: c34e45caff4eea0c89877e3c03b2ce39f0d24f378fda2db092765a7a454f3ba2
-- Independent of full receipt retention. The endpoint lock orders inserts,
-- even when clocks tie or a setup receipt outlives the replay window.
CREATE TABLE policy_application_replays (
    acknowledgement_id uuid PRIMARY KEY,
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id) ON DELETE CASCADE,
    content_digest bytea NOT NULL CHECK (octet_length(content_digest) = 32),
    received_at timestamptz NOT NULL,
    receipt_order bigint GENERATED ALWAYS AS IDENTITY
);

CREATE INDEX policy_application_replays_endpoint_order_idx
    ON policy_application_replays (endpoint_id, receipt_order DESC);

REVOKE ALL ON policy_application_replays FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON policy_application_replays TO brewmdm_app;
