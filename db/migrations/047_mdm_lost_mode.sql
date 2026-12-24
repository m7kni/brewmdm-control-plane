-- brewmdm-migration: 047
-- from-digest: 9b81f35d5bda713e3388f7110249a512df01bfbab47efe74de16ca9034f49327
-- to-digest: a6d08a8c03fe8c1fe3f7379ef3a47237616008851bcf20132f1c658446487b4c
-- Lost Mode location is personal data. Only the last fix per enrolment is kept,
-- and only until expires_at; the maintenance sweep deletes expired rows and
-- every read refuses one. The bound mirrors BREWMDM_MDM_LOCATION_RETENTION_SECONDS
-- (1 hour to 7 days). Coordinates never enter command results, history or audit.
CREATE TABLE mdm_device_locations (
    enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    command_id uuid NOT NULL REFERENCES mdm_commands(id) ON DELETE CASCADE,
    latitude double precision NOT NULL CHECK (latitude BETWEEN -90 AND 90),
    longitude double precision NOT NULL CHECK (longitude BETWEEN -180 AND 180),
    horizontal_accuracy double precision CHECK (horizontal_accuracy > '-Infinity' AND horizontal_accuracy < 'Infinity'),
    vertical_accuracy double precision CHECK (vertical_accuracy > '-Infinity' AND vertical_accuracy < 'Infinity'),
    altitude double precision CHECK (altitude > '-Infinity' AND altitude < 'Infinity'),
    speed double precision CHECK (speed > '-Infinity' AND speed < 'Infinity'),
    course double precision CHECK (course > '-Infinity' AND course < 'Infinity'),
    reported_at timestamptz CHECK (isfinite(reported_at)),
    received_at timestamptz NOT NULL CHECK (isfinite(received_at)),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    CHECK (expires_at >= received_at + make_interval(secs => 3600)
       AND expires_at <= received_at + make_interval(secs => 604800))
);
CREATE INDEX mdm_device_locations_expiry_idx ON mdm_device_locations (expires_at);
REVOKE ALL ON mdm_device_locations FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON mdm_device_locations TO brewmdm_app;
-- A fix never outlives the holder it belongs to. Authenticate (re-enrolment)
-- disables every enrolment on the channel in the same transaction that clears
-- its queue; check-out, retirement and push-token loss disable or check out
-- the enrolment. Each of those updates deletes the fix in that transaction.
CREATE FUNCTION mdm_device_locations_purge_inactive() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM mdm_device_locations WHERE enrolment_id = NEW.id;
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION mdm_device_locations_purge_inactive() FROM PUBLIC;
CREATE TRIGGER mdm_device_locations_purge_inactive AFTER UPDATE OF enabled, checked_out ON mdm_enrolments
FOR EACH ROW WHEN (NOT NEW.enabled OR NEW.checked_out) EXECUTE FUNCTION mdm_device_locations_purge_inactive();

-- A device in Lost Mode answers other commands with 12078. The queue parks
-- such a command with this alarm instead of failing or retrying it.
ALTER TABLE mdm_command_queue_alarms DROP CONSTRAINT mdm_command_queue_alarms_alarm_kind_check;
ALTER TABLE mdm_command_queue_alarms ADD CONSTRAINT mdm_command_queue_alarms_alarm_kind_check
    CHECK (alarm_kind IN ('expired', 'routing', 'certificate', 'lost-mode'));

DO $lost_mode_audit$
DECLARE old_expression text; constraint_name text;
BEGIN
    FOREACH constraint_name IN ARRAY ARRAY['audit_events_event_type_check','audit_events_actor_subject_check','audit_events_check','audit_events_check2'] LOOP
        SELECT pg_get_expr(conbin,conrelid) INTO STRICT old_expression FROM pg_constraint
        WHERE conrelid='audit_events'::regclass AND conname=constraint_name;
        EXECUTE format('ALTER TABLE audit_events DROP CONSTRAINT %I',constraint_name);
        EXECUTE format('ALTER TABLE audit_events ADD CONSTRAINT %I CHECK ((event_type NOT IN (''mdm.lost-mode.requested'',''mdm.location.read'') AND (%s)) OR event_type IN (''mdm.lost-mode.requested'',''mdm.location.read'')) NOT VALID',constraint_name,old_expression);
    END LOOP;
END $lost_mode_audit$;
-- Value-free: no message, phone number, footnote or coordinate is admitted.
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_lost_mode_check CHECK (
    event_type NOT IN ('mdm.lost-mode.requested','mdm.location.read') OR (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data)='object'
        AND data->'schemaVersion'='1'::jsonb
        AND ((event_type='mdm.lost-mode.requested'
            AND data ?& ARRAY['schemaVersion','commandUuid','command']
            AND data - ARRAY['schemaVersion','commandUuid','command']='{}'::jsonb
            AND jsonb_typeof(data->'commandUuid')='string'
            AND ((data->>'commandUuid')::uuid)::text=data->>'commandUuid'
            AND (data->>'commandUuid')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
            AND jsonb_typeof(data->'command')='string'
            AND data->>'command' IN ('EnableLostMode','DisableLostMode','PlayLostModeSound','DeviceLocation'))
          OR (event_type='mdm.location.read'
            AND data ?& ARRAY['schemaVersion','present']
            AND data - ARRAY['schemaVersion','present']='{}'::jsonb
            AND jsonb_typeof(data->'present')='boolean'))
    ) IS TRUE
) NOT VALID;
