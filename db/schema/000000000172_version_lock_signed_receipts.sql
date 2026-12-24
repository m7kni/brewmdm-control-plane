-- Version-lock application receipts are device-key-signed protocol envelopes.
-- Keep the exact envelope alongside projections so historical evidence can be
-- re-verified without making a retired key active again.
ALTER TABLE version_lock_assignments
    ADD CONSTRAINT version_lock_assignments_endpoint_revision_digest_key
    UNIQUE (endpoint_id, effective_revision, manifest_digest);

CREATE TABLE version_lock_signed_application_receipts (
    receipt_id uuid PRIMARY KEY,
    instance_id uuid NOT NULL REFERENCES brewmdm_instance_identity (instance_id),
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id),
    device_key_id uuid NOT NULL,
    device_key_fingerprint bytea NOT NULL CHECK (octet_length(device_key_fingerprint) = 32),
    device_authority_version bigint NOT NULL CHECK (device_authority_version > 0),
    effective_revision bigint NOT NULL CHECK (effective_revision > 0),
    manifest_digest bytea NOT NULL CHECK (octet_length(manifest_digest) = 32),
    outcome text NOT NULL CHECK (outcome IN ('applied', 'refused', 'failed')),
    reason text,
    occurred_at_wire text NOT NULL CHECK (occurred_at_wire <> ''),
    occurred_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL,
    signed_receipt bytea NOT NULL CHECK (octet_length(signed_receipt) > 0),
    FOREIGN KEY (endpoint_id, device_key_id) REFERENCES device_keys (device_id, id),
    FOREIGN KEY (endpoint_id, effective_revision, manifest_digest)
        REFERENCES version_lock_assignments (endpoint_id, effective_revision, manifest_digest)
);

CREATE INDEX version_lock_signed_receipts_key_idx
    ON version_lock_signed_application_receipts (endpoint_id, device_key_id, received_at DESC);

GRANT SELECT, INSERT ON version_lock_signed_application_receipts TO brewmdm_app;
