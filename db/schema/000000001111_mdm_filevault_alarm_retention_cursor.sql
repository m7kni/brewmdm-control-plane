-- Obsolete-alarm retention examines a bounded window per maintenance pass,
-- in (recorded_at, id) order from a resumable position, so claims that stay
-- protected are not rescanned on every tick. The index serves that window;
-- the single cursor row holds the position, and both null means the start.
-- The cursor carries no device, key, digest or escrow identity.
CREATE INDEX mdm_filevault_rotation_alarms_retention_idx
    ON mdm_filevault_rotation_alarms (recorded_at, id);
CREATE TABLE mdm_filevault_rotation_alarm_retention_cursor (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    recorded_at timestamptz CHECK (isfinite(recorded_at)),
    alarm_id uuid,
    CHECK ((recorded_at IS NULL) = (alarm_id IS NULL))
);
INSERT INTO mdm_filevault_rotation_alarm_retention_cursor (singleton) VALUES (true);
REVOKE ALL ON mdm_filevault_rotation_alarm_retention_cursor FROM PUBLIC;
GRANT SELECT ON mdm_filevault_rotation_alarm_retention_cursor TO brewmdm_app;
GRANT UPDATE (recorded_at, alarm_id) ON mdm_filevault_rotation_alarm_retention_cursor TO brewmdm_app;
