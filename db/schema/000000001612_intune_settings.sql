-- A provider is a stable tenant identity. The active connection changes on
-- every credential save, and its receipts are never inferred from that identity.
ALTER TABLE external_device_metadata_provider_configurations
    ADD COLUMN connection_id uuid,
    ADD COLUMN cadence_seconds bigint,
    ADD COLUMN sealed_credential bytea,
    ADD CONSTRAINT external_device_metadata_connection_complete CHECK (
        (connection_id IS NULL AND cadence_seconds IS NULL AND sealed_credential IS NULL) OR
        (connection_id IS NOT NULL AND enabled AND cadence_seconds IS NOT NULL AND cadence_seconds > 0
         AND sealed_credential IS NOT NULL AND octet_length(sealed_credential) > 0)
    );

CREATE UNIQUE INDEX external_device_metadata_one_connected_provider
    ON external_device_metadata_provider_configurations (provider_kind) WHERE connection_id IS NOT NULL;

ALTER TABLE external_device_metadata_sync_runs ADD COLUMN connection_id uuid;
CREATE INDEX external_device_metadata_sync_runs_connection_idx
    ON external_device_metadata_sync_runs (provider_configuration_id, connection_id, finished_at DESC);

GRANT UPDATE (client_id, connection_id, cadence_seconds, sealed_credential)
    ON external_device_metadata_provider_configurations TO brewmdm_app;
