-- The catalogue is closed: subscriptions can only name a stable event that
-- notification payloads know how to project without source records or secrets.
CREATE TABLE notification_event_catalogue (
    event_type text PRIMARY KEY,
    display_name text NOT NULL CHECK (display_name <> ''),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

INSERT INTO notification_event_catalogue (event_type, display_name) VALUES
    ('operation.failed', 'Operation failed'),
    ('campaign.completed', 'Campaign completed'),
    ('endpoint.stopped-reporting', 'Endpoint stopped reporting'),
    ('endpoint.enrolled', 'Endpoint enrolled'),
    ('endpoint.retired', 'Endpoint retired'),
    ('policy.activation-failed', 'Policy activation failed'),
    ('endpoint.out-of-conformance', 'Endpoint out of conformance'),
    ('endpoint-update.rollout-halted', 'Endpoint update rollout halted'),
    ('endpoint-update.ring-promoted', 'Endpoint update ring promoted'),
    ('vulnerability.critical-found', 'Critical vulnerability found'),
    ('catalogue.request-awaiting-approval', 'Catalogue request awaiting approval'),
    ('mdm.push.token-dead', 'MDM push token is no longer valid'),
    ('mdm.enrolment.inactive', 'MDM enrolment is inactive'),
    ('mdm.push.routing-failure', 'MDM push routing failed'),
    ('mdm.credential.expiring', 'MDM push certificate is expiring');

REVOKE ALL ON notification_event_catalogue FROM PUBLIC;
GRANT SELECT ON notification_event_catalogue TO brewmdm_app;
