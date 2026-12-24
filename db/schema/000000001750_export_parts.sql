-- An export artifact is stored in parts, so that neither making nor downloading
-- it holds the whole file. The devices an export names are stored beside it:
-- erasing one of them removes the export's content, and a download checks them.
ALTER TABLE materialized_export_artifacts
    DROP CONSTRAINT materialized_export_artifacts_export_id_format_content_dige_key,
    DROP CONSTRAINT materialized_export_artifacts_pkey,
    ADD COLUMN part integer NOT NULL DEFAULT 0 CHECK (part >= 0),
    ADD PRIMARY KEY (export_id, format, part);

-- The job is stored before its parts, and counts its rows afterwards.
GRANT UPDATE (row_count) ON materialized_export_jobs TO brewmdm_app;

CREATE TABLE materialized_export_devices (
    export_id uuid NOT NULL REFERENCES materialized_export_jobs(id) ON DELETE CASCADE,
    device_id uuid NOT NULL,
    PRIMARY KEY (export_id, device_id)
);

CREATE INDEX materialized_export_devices_device_idx
    ON materialized_export_devices (device_id);

REVOKE ALL ON materialized_export_devices FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON materialized_export_devices TO brewmdm_app;
