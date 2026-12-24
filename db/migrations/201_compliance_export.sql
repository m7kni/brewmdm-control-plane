-- brewmdm-migration: 201
-- from-digest: 565c3cfe32ddcd2ad9b4829bc320cc7ab540ed4a9913535b7ed6c09939a570e2
-- to-digest: 87f4124270c4757538c630dad94459ddf4da32ae958ab073fcf68cb54fb06a3d

-- Provisional payload only. Root attaches the allocated append-only fragment
-- and the linked migration to the exact predecessor. No rows are rewritten.
ALTER TABLE materialized_export_jobs
    DROP CONSTRAINT materialized_export_jobs_model_check,
    ADD CONSTRAINT materialized_export_jobs_model_check CHECK (model IN (
        'devices', 'installed-packages', 'package-rollups', 'licences',
        'operations-outcomes', 'policy-revisions', 'vulnerability-findings',
        'compliance-posture-devices'
    ));

-- The server writes this count in the same transaction as its sealed export
-- event. Audit retention cascades independently of artifact expiry.
CREATE TABLE compliance_export_audit_summaries (
    event_id uuid PRIMARY KEY REFERENCES audit_events(id) ON DELETE CASCADE,
    row_count bigint NOT NULL CHECK (row_count >= 0)
);

REVOKE ALL ON compliance_export_audit_summaries FROM PUBLIC;
GRANT SELECT, INSERT ON compliance_export_audit_summaries TO brewmdm_app;
