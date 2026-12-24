-- brewmdm-migration: 091
-- from-digest: 0b5db2747dcbf8846e1c85fe3613b8b10e07b659b115561ae800e2d2b127d45f
-- to-digest: c0d328cb65e06cf918ffcfbda8aed58496f7ca5b6a2fdaab187ef8c2b8d26ae4

-- Agentless MDM enrolments selected by a dynamic group revision. A member here
-- is an MDM device-channel enrolment with no active, correlated agent endpoint,
-- identified by its enrolment id. device_group_memberships stays endpoint-only,
-- so every consumer that resolves agent endpoints is unaffected by these rows.
CREATE TABLE device_group_enrolment_memberships (
    group_id uuid NOT NULL,
    revision bigint NOT NULL,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments (id),
    PRIMARY KEY (group_id, revision, enrolment_id),
    -- Group deletion removes revisions explicitly; their agentless members go with them.
    FOREIGN KEY (group_id, revision)
        REFERENCES device_group_revisions (group_id, revision) ON DELETE CASCADE
);

CREATE INDEX device_group_enrolment_memberships_enrolment_idx
    ON device_group_enrolment_memberships (enrolment_id, group_id, revision);

REVOKE ALL ON device_group_enrolment_memberships FROM PUBLIC;
GRANT SELECT, INSERT ON device_group_enrolment_memberships TO brewmdm_app;
