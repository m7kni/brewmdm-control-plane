-- brewmdm-migration: 178
-- from-digest: 46f9252434364beff5bebcd0bc0e771ea1bcf811f09c779f2a08277e79142fc8
-- to-digest: 4a3cfe066910829e6aa2ae0b0b9eeaada92e483883627761ca13191f3fa9e560

-- Report digests at a local time (#1701). A schedule is an interval, or a daily
-- or weekly occurrence at a local time in a named time zone. Local weekday 0 is
-- Sunday. A daily or weekly row keeps a nominal cadence_seconds. Existing rows
-- stay interval schedules and are otherwise unchanged.
ALTER TABLE report_schedules
    ADD COLUMN schedule_kind text NOT NULL DEFAULT 'interval',
    ADD COLUMN local_time time,
    ADD COLUMN local_weekday smallint,
    ADD COLUMN time_zone text,
    ADD CONSTRAINT report_schedules_schedule_kind_check
        CHECK (schedule_kind IN ('interval', 'daily', 'weekly')),
    ADD CONSTRAINT report_schedules_local_weekday_check
        CHECK (local_weekday BETWEEN 0 AND 6),
    ADD CONSTRAINT report_schedules_local_timing_check CHECK (
        (schedule_kind = 'interval' AND local_time IS NULL AND local_weekday IS NULL AND time_zone IS NULL)
        OR (schedule_kind = 'daily' AND local_time IS NOT NULL AND local_weekday IS NULL AND time_zone IS NOT NULL)
        OR (schedule_kind = 'weekly' AND local_time IS NOT NULL AND local_weekday IS NOT NULL AND time_zone IS NOT NULL)
    );