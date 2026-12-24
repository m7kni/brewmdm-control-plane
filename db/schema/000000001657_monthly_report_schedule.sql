-- Keep local_weekday for weekly schedules and store the monthly anchor separately.
ALTER TABLE report_schedules
    ADD COLUMN local_month_day smallint,
    DROP CONSTRAINT report_schedules_schedule_kind_check,
    DROP CONSTRAINT report_schedules_local_timing_check,
    ADD CONSTRAINT report_schedules_schedule_kind_check
        CHECK (schedule_kind IN ('interval', 'daily', 'weekly', 'monthly')),
    ADD CONSTRAINT report_schedules_local_month_day_check
        CHECK (local_month_day BETWEEN 1 AND 31),
    ADD CONSTRAINT report_schedules_local_timing_check CHECK (
        (schedule_kind = 'interval' AND local_time IS NULL AND local_weekday IS NULL
            AND local_month_day IS NULL AND time_zone IS NULL)
        OR (schedule_kind = 'daily' AND local_time IS NOT NULL AND local_weekday IS NULL
            AND local_month_day IS NULL AND time_zone IS NOT NULL)
        OR (schedule_kind = 'weekly' AND local_time IS NOT NULL AND local_weekday IS NOT NULL
            AND local_month_day IS NULL AND time_zone IS NOT NULL)
        OR (schedule_kind = 'monthly' AND local_time IS NOT NULL AND local_weekday IS NULL
            AND local_month_day IS NOT NULL AND time_zone IS NOT NULL)
    );
