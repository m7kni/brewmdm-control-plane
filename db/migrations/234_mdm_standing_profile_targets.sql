-- brewmdm-migration: 234
-- from-digest: cafd2c5f3e84be967d49dbd5b97e8e8515b584b293c3698fa6862caa12661a78
-- to-digest: 36319a24df6f58cee8cebe886c5359ee8a2c9bc28c655e9718217980c55ad952

-- A standing audience is an explicit profile selector. Existing rows keep
-- their selectors and have no platform restriction.
ALTER TABLE mdm_layer_assignments
    ADD COLUMN selector_platform text,
    DROP CONSTRAINT mdm_layer_assignments_selector_kind_check,
    ADD CONSTRAINT mdm_layer_assignments_selector_kind_check
        CHECK (selector_kind IN ('device', 'group', 'all-devices')),
    ADD CONSTRAINT mdm_layer_assignments_standing_selector_check CHECK (
        (selector_kind <> 'all-devices' AND selector_platform IS NULL)
        OR (selector_kind = 'all-devices' AND authoring_kind = 'profile'
            AND enrolment_id IS NULL AND group_id IS NULL AND cohort_workload_id IS NULL
            AND (selector_platform IS NULL OR selector_platform IN ('macos', 'ios')))
    );

ALTER TABLE mdm_layer_triggers
    ADD COLUMN after_enrolment_id uuid,
    DROP CONSTRAINT mdm_layer_triggers_kind_check,
    ADD CONSTRAINT mdm_layer_triggers_kind_check CHECK (kind IN (
        'assignment', 'group_priority', 'route', 'enrolment', 'adapter_version',
        'correlation_resolution', 'standing_profile'
    )),
    ADD CONSTRAINT mdm_layer_triggers_standing_profile_check CHECK (
        (kind <> 'standing_profile' AND after_enrolment_id IS NULL)
        OR (kind = 'standing_profile' AND assignment_id IS NOT NULL AND enrolment_id IS NULL AND group_id IS NULL)
    );

CREATE INDEX mdm_layer_triggers_standing_profile_idx ON mdm_layer_triggers (id)
    WHERE kind = 'standing_profile';

-- Read-only provenance from the latest evaluation, independent of whether
-- delivery material changed. Existing evaluations have no standing evidence.
ALTER TABLE mdm_layer_evaluations
    ADD COLUMN standing_identity_overlaps jsonb
        CHECK (standing_identity_overlaps IS NULL OR jsonb_typeof(standing_identity_overlaps) = 'array');
