-- #4536: a default time zone for iPhones and iPads at automated enrolment.

-- What the mdm.ade.defaultTimeZone setting did for an automated enrolment of an
-- iPhone or iPad. One row holds one Authenticate generation, so the default is
-- sent once for each enrolment. A null time_zone means that nothing was sent.
CREATE TABLE mdm_enrolment_time_zones (
    enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments (id) ON DELETE CASCADE,
    authentication_generation uuid NOT NULL,
    time_zone text CHECK (time_zone <> ''),
    queue_id uuid UNIQUE REFERENCES mdm_enrolment_queue (id) ON DELETE SET NULL,
    decided_at timestamptz NOT NULL,
    CHECK (time_zone IS NOT NULL OR queue_id IS NULL)
);
REVOKE ALL ON mdm_enrolment_time_zones FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_enrolment_time_zones TO brewmdm_app;
GRANT UPDATE (authentication_generation, time_zone, queue_id, decided_at) ON mdm_enrolment_time_zones TO brewmdm_app;

-- The setting applies to enrolments after this. Every device already enrolled
-- counts as decided, so a default chosen later does not reach it.
INSERT INTO mdm_enrolment_time_zones (enrolment_id, authentication_generation, decided_at)
SELECT e.id, d.authentication_generation, clock_timestamp()
FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id = e.device_channel_id
WHERE e.ade AND e.user_channel_id IS NULL AND d.platform = 'ios' AND d.authentication_generation IS NOT NULL;
