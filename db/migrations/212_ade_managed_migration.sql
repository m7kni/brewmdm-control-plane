-- brewmdm-migration: 212
-- from-digest: 7b1dec60c4fa469dd432dba3a24975171cf935b639ef041d66a1fbc3cc0db0d9
-- to-digest: 2077ca003157ca96bfae64a38b215509edbf51e922cbb010b92812a23a755547
-- A destination-side reception, scoped to the signed bridge authentication.
-- An Authenticate alone is not a migration-in. Only activation binds the
-- actual destination enrolment. The command UUID is retained even after queue
-- retention or a subsequent Authenticate removes the command.
CREATE TABLE mdm_ade_managed_migrations (
    challenge_sha256 bytea PRIMARY KEY REFERENCES mdm_ade_enrolment_bridges(challenge_sha256) ON DELETE CASCADE,
    authentication_generation uuid,
    apple_deadline timestamptz NOT NULL,
    predecessor_enrolment_id uuid,
    enrolment_id uuid REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    activated_at timestamptz,
    -- The last usable signed declaration receipt for this pending generation.
    declaration_receipt_id uuid,
    release_outcome text CHECK (release_outcome IN ('ready','incomplete')),
    release_command_uuid uuid UNIQUE,
    released_at timestamptz,
    CHECK ((enrolment_id IS NULL) = (activated_at IS NULL)),
    CHECK ((enrolment_id IS NULL) = (authentication_generation IS NULL)),
    CHECK (enrolment_id IS NULL OR predecessor_enrolment_id IS NULL OR enrolment_id = predecessor_enrolment_id),
    CHECK ((release_outcome IS NULL) = (release_command_uuid IS NULL)),
    CHECK ((release_outcome IS NULL) = (released_at IS NULL)),
    CHECK (released_at IS NULL OR (activated_at IS NOT NULL AND released_at >= activated_at))
);
CREATE UNIQUE INDEX mdm_ade_managed_migrations_enrolment_generation_idx
    ON mdm_ade_managed_migrations(enrolment_id, authentication_generation) WHERE enrolment_id IS NOT NULL;

REVOKE ALL ON mdm_ade_managed_migrations FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_ade_managed_migrations TO brewmdm_app;
GRANT UPDATE (apple_deadline, authentication_generation, enrolment_id, activated_at, declaration_receipt_id, release_outcome, release_command_uuid, released_at)
    ON mdm_ade_managed_migrations TO brewmdm_app;
