-- brewmdm-migration: 230
-- from-digest: 9267bef6b4948e7ff7eb828101ad808c4671d03696dace78ce849432039ef2aa
-- to-digest: 4e3afc0b9c859b9c7205a6a96f0b59390280dc5078d37e8575d7ee25cbf16f06

-- Retirement hides an unused definition without deleting Apple or enrolment evidence.
ALTER TABLE mdm_ade_profiles
    ADD COLUMN retired_at timestamptz CHECK (isfinite(retired_at)),
    ADD COLUMN retired_by uuid REFERENCES users(id),
    ADD CHECK ((retired_at IS NULL) = (retired_by IS NULL));
