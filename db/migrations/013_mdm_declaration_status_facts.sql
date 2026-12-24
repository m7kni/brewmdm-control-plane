-- brewmdm-migration: 013
-- from-digest: e75c41873f1e7a988283ec8c43f655434fea47fabfa54a226a0df3f916dafee3
-- to-digest: 20a09b0023d096ca345e94d81b1e9249f118cdc17773ce0934e76449054ed178
-- The declarative status projection is deliberately path-addressed rather than
-- a second device model, mirroring mdm_inventory_facts. A status item's own
-- dotted name is the path for a whole-value item; an incremental-array item
-- adds its element's reported identifier in brackets. No positional index ever
-- appears, because an incremental report's array is keyed by identifier and not
-- by position. Device-reported data only; it grants no authority.
CREATE TABLE mdm_declaration_status_facts (
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    status_item text NOT NULL CHECK (length(status_item) > 0),
    path text NOT NULL CHECK (length(path) > 0 AND octet_length(path) <= 512),
    value jsonb NOT NULL,
    observed_at timestamptz NOT NULL,
    report_id uuid NOT NULL REFERENCES mdm_declaration_status_reports(id) ON DELETE CASCADE,
    PRIMARY KEY (enrolment_id, path),
    CHECK (
        path = status_item
        OR (starts_with(path, status_item || '[') AND right(path, 1) = ']')
    )
);

CREATE INDEX mdm_declaration_status_facts_enrolment_item_idx
    ON mdm_declaration_status_facts (enrolment_id, status_item);

CREATE INDEX mdm_declaration_status_facts_report_idx
    ON mdm_declaration_status_facts (report_id);

-- The ingest cursor is the freshness authority. It is NOT max(observed_at):
-- a byte-identical replay is deduplicated by report digest and never advances a
-- fact's observed_at, but it does advance last_report_at.
-- last_report_id is NOT NULL on BOTH arms of the cursor upsert, including on a
-- replay where the report insert conflicted and returned nothing. 4.6 freezes
-- GetMDMDeclarationStatusReportIDByDigest, which recovers the conflicting row's
-- id so this column always has a value to bind.
CREATE TABLE mdm_declaration_status_ingest (
    enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    last_report_id uuid NOT NULL REFERENCES mdm_declaration_status_reports(id) ON DELETE CASCADE,
    last_report_at timestamptz NOT NULL,
    last_full_report_at timestamptz,
    capabilities_observed_at timestamptz,
    manifest_recompute_failed_at timestamptz,
    applied_tally bigint NOT NULL DEFAULT 0 CHECK (applied_tally >= 0),
    replay_tally bigint NOT NULL DEFAULT 0 CHECK (replay_tally >= 0),
    dropped_tally bigint NOT NULL DEFAULT 0 CHECK (dropped_tally >= 0),
    unknown_tally bigint NOT NULL DEFAULT 0 CHECK (unknown_tally >= 0)
);

REVOKE ALL ON mdm_declaration_status_facts, mdm_declaration_status_ingest FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON mdm_declaration_status_facts TO brewmdm_app;
GRANT SELECT, INSERT ON mdm_declaration_status_ingest TO brewmdm_app;
GRANT UPDATE (last_report_id, last_report_at, last_full_report_at, capabilities_observed_at,
    manifest_recompute_failed_at, applied_tally, replay_tally, dropped_tally, unknown_tally)
    ON mdm_declaration_status_ingest TO brewmdm_app;
