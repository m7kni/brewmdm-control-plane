-- brewmdm-migration: 202
-- from-digest: 87f4124270c4757538c630dad94459ddf4da32ae958ab073fcf68cb54fb06a3d
-- to-digest: db38fed961f2771dba812c6447dc521f002a2d3f5fb6735bf3f0842142bb70fa

-- Provisional payload only. Root must allocate the schema fragment and step.
-- No existing commands qualify as coverage; this table starts empty.
CREATE TABLE mdm_automatic_declarative_syncs (
    enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    authentication_generation uuid NOT NULL,
    queue_id uuid NOT NULL,
    declarations_token text NOT NULL,
    observed boolean NOT NULL DEFAULT false
);

-- The queue ID deliberately survives expiry or removal: a missing command does
-- not prove the current generation was told to synchronise.
REVOKE ALL ON mdm_automatic_declarative_syncs FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_automatic_declarative_syncs TO brewmdm_app;
GRANT UPDATE (authentication_generation, queue_id, declarations_token, observed)
    ON mdm_automatic_declarative_syncs TO brewmdm_app;

-- Queue-scoped ownership survives movement of the current debt pointer. An
-- attempted command can be retried after NotNow even if another token was
-- announced in the meantime. Real queue removal cascades its coverage.
CREATE TABLE mdm_automatic_declarative_sync_coverage (
    queue_id uuid PRIMARY KEY REFERENCES mdm_enrolment_queue(id) ON DELETE CASCADE,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    authentication_generation uuid NOT NULL,
    declarations_token text NOT NULL
);
CREATE INDEX mdm_automatic_declarative_sync_coverage_lookup
    ON mdm_automatic_declarative_sync_coverage (enrolment_id, authentication_generation, declarations_token);
REVOKE ALL ON mdm_automatic_declarative_sync_coverage FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_automatic_declarative_sync_coverage TO brewmdm_app;

-- The legacy marker combines two outcomes. Classify only new writes and join
-- the detail to the exact marker and generation, never to an earlier marker.
CREATE TABLE mdm_declarative_manifest_diagnostics (
    enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    authentication_generation uuid NOT NULL,
    marked_at timestamptz NOT NULL,
    kind text NOT NULL CHECK (kind IN ('stale-answer', 'evaluation-failed'))
);
REVOKE ALL ON mdm_declarative_manifest_diagnostics FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_declarative_manifest_diagnostics TO brewmdm_app;
GRANT UPDATE (authentication_generation, marked_at, kind)
    ON mdm_declarative_manifest_diagnostics TO brewmdm_app;
