-- Replay is classified against the last APPLIED report, never against the last
-- received one. A report-digest conflict alone is not a replay: identical
-- canonical bytes recur legitimately, both for a report stored before ingestion
-- existed and for any A -> B -> A state sequence, and neither was ever
-- projected. This corrects the comment at 903:27-33, which reads as though a
-- digest match always means the content is already reflected in the facts.
-- NULL means nothing has been projected for this enrolment yet, and it is the
-- value every pre-existing row keeps: the cursor cannot say whether its last
-- event was an application or a replay, so it is deliberately not backfilled.
-- A NULL or mismatched value costs one idempotent re-projection, never a
-- swallowed report. If future report retention deletes an older applied report,
-- ON DELETE SET NULL preserves the cursor's freshness and tallies: NULL is the
-- safe degradation, while CASCADE would delete the entire cursor row.
ALTER TABLE mdm_declaration_status_ingest
    ADD COLUMN last_applied_report_id uuid
        REFERENCES mdm_declaration_status_reports(id) ON DELETE SET NULL;

GRANT UPDATE (last_applied_report_id) ON mdm_declaration_status_ingest TO brewmdm_app;
