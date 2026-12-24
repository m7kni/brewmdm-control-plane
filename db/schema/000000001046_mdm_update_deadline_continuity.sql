-- Deadline continuity is scoped to an enrolment identity, not its device or
-- authentication generation. Withdrawal and retarget never delete its floor.
CREATE TABLE mdm_update_deadline_floors (
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id),
    os_version text NOT NULL,
    local_deadline text NOT NULL,
    PRIMARY KEY (enrolment_id, os_version)
);
REVOKE ALL ON mdm_update_deadline_floors FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON mdm_update_deadline_floors TO brewmdm_app;

-- Append-only transaction audit and single-use identity for the exact inline
-- acknowledgement. No reusable approval token or blanket override is stored.
CREATE TABLE mdm_update_deadline_acknowledgements (
    actor_user_id uuid NOT NULL REFERENCES users(id),
    -- Immutable attribution only: expired browser sessions are transient and
    -- must remain physically reclaimable without changing this audit record.
    session_id uuid NOT NULL,
    mutation_fingerprint text NOT NULL,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id),
    os_version text NOT NULL,
    before_deadline text NOT NULL,
    after_deadline text NOT NULL,
    reason text NOT NULL CHECK (btrim(reason) <> ''),
    acknowledged_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (actor_user_id, mutation_fingerprint, enrolment_id, os_version, before_deadline, after_deadline),
    CHECK (after_deadline > before_deadline)
);
REVOKE ALL ON mdm_update_deadline_acknowledgements FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_update_deadline_acknowledgements TO brewmdm_app;
