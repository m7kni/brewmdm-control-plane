-- Retirement hides an unused definition without deleting Apple or enrolment evidence.
ALTER TABLE mdm_ade_profiles
    ADD COLUMN retired_at timestamptz CHECK (isfinite(retired_at)),
    ADD COLUMN retired_by uuid REFERENCES users(id),
    ADD CHECK ((retired_at IS NULL) = (retired_by IS NULL));
