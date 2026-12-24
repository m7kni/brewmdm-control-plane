-- brewmdm-migration: 167
-- from-digest: 2e605333fa0da3e365f691e946f5e4b9c92c95ea9320b252dae87f346efdd8f3
-- to-digest: 885363fbf3fb36dcc3a175da117619b42e27affc1c8df76538f284bf04e31d00

-- Patch compliance (#1569). A detected finding transition records the graded
-- severity it was detected at, so time to patch per severity survives the
-- pruning of superseded assessment snapshots. Rows written before this step
-- carry no severity and read back as the finding's current grade, if any.
ALTER TABLE advisory_finding_transitions
    ADD COLUMN severity text CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unrated'));

-- The patch-compliance report joins the scheduled digest vocabulary.
ALTER TABLE report_schedule_types DROP CONSTRAINT report_schedule_types_report_type_check;
ALTER TABLE report_schedule_types ADD CONSTRAINT report_schedule_types_report_type_check CHECK (report_type IN (
    'compliance-posture', 'software-inventory', 'policy-violations',
    'operation-outcomes', 'endpoint-update-variants', 'patch-compliance'
));

-- An advisory refresh raises at most one overdue-remediation notification,
-- and only when a finding crossed its Owner-set deadline since the last one.
ALTER TABLE advisory_notification_events DROP CONSTRAINT advisory_notification_events_event_type_check;
ALTER TABLE advisory_notification_events ADD CONSTRAINT advisory_notification_events_event_type_check CHECK (event_type IN (
    'advisory.provider-failed',
    'advisory.provider-stale',
    'vulnerability.critical-found',
    'vulnerability.remediation-overdue'
));
ALTER TABLE advisory_notification_events DROP CONSTRAINT advisory_notification_events_provider_check;
ALTER TABLE advisory_notification_events
    ADD CONSTRAINT advisory_notification_events_provider_check CHECK (
        (event_type IN ('vulnerability.critical-found', 'vulnerability.remediation-overdue') AND provider IS NULL)
        OR (event_type IN ('advisory.provider-failed', 'advisory.provider-stale') AND provider IS NOT NULL)
    ) NOT VALID;
CREATE UNIQUE INDEX advisory_notification_events_overdue_once_idx
    ON advisory_notification_events (refresh_id, event_type)
    WHERE event_type = 'vulnerability.remediation-overdue';

INSERT INTO notification_event_catalogue (event_type, display_name) VALUES
    ('vulnerability.remediation-overdue', 'Vulnerability remediation overdue');
