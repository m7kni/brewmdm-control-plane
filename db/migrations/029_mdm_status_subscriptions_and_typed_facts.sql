-- brewmdm-migration: 029
-- from-digest: bdfb7298d792385e4038a2bcd7130ef798dff1c9f9661854f3d7c465de5a38af
-- to-digest: b644773c65576be75ba19ba1efc3d29cc7776cc77ec025c7ec7f4482142d9954

DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM mdm_declarations WHERE
        declaration_type = 'com.apple.configuration.management.status-subscriptions'
        OR starts_with(identifier, 'com.brewmdm.status-subscriptions.')) THEN
        RAISE EXCEPTION 'BMC0238_STATUS_SUBSCRIPTION_PREREQUISITE';
    END IF;
END $$;

ALTER TABLE mdm_declarations DROP CONSTRAINT mdm_declarations_origin_check;
ALTER TABLE mdm_declarations ADD CONSTRAINT mdm_declarations_origin_check
    CHECK (origin IN ('operator', 'profile_route', 'status_subscription'));
ALTER TABLE mdm_declarations ADD CONSTRAINT mdm_declarations_status_subscription_origin_check CHECK (
    (origin = 'status_subscription') =
    (starts_with(identifier, 'com.brewmdm.status-subscriptions.'))
    AND (declaration_type <> 'com.apple.configuration.management.status-subscriptions' OR origin = 'status_subscription')
    AND (origin <> 'status_subscription' OR
        (declaration_class = 'configuration' AND declaration_type = 'com.apple.configuration.management.status-subscriptions'
            AND identifier ~ '^com\.brewmdm\.status-subscriptions\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') OR
        (declaration_class = 'activation' AND declaration_type = 'com.apple.activation.simple'
            AND identifier ~ '^com\.brewmdm\.status-subscriptions\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.activation$'))
);

ALTER TABLE mdm_declaration_status_reports ADD CONSTRAINT mdm_declaration_status_reports_id_enrolment_key UNIQUE (id, enrolment_id);
CREATE TABLE mdm_enrolment_device_facts (
    enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    projection_version integer NOT NULL CHECK (projection_version = 1),
    device_facts jsonb NOT NULL CHECK (jsonb_typeof(device_facts) = 'object'),
    last_applied_report_id uuid NOT NULL,
    updated_at timestamptz NOT NULL,
    FOREIGN KEY (last_applied_report_id, enrolment_id)
        REFERENCES mdm_declaration_status_reports(id, enrolment_id) ON DELETE CASCADE
);
REVOKE ALL ON mdm_enrolment_device_facts FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_enrolment_device_facts TO brewmdm_app;
GRANT UPDATE (projection_version, device_facts, last_applied_report_id, updated_at)
    ON mdm_enrolment_device_facts TO brewmdm_app;
