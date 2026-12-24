-- brewmdm-migration: 134
-- from-digest: 7c4bc4d946574e2a2c621d4e7effb46b92940e10058cbc17a3cdad1ac0d3b3b1
-- to-digest: b5bb72cb8258108103646066ddb2a6fe475f9813d6db21cc55929f293217795f

-- One durable repair opportunity for a release whose wake was removed by
-- NotNow. APNs retries and receipt deletion must not restore the opportunity.
CREATE TABLE mdm_ade_release_wake_repairs (
    queue_id uuid PRIMARY KEY REFERENCES mdm_enrolment_queue(id) ON DELETE CASCADE,
    authentication_generation uuid NOT NULL,
    spent boolean NOT NULL DEFAULT false
);
REVOKE ALL ON mdm_ade_release_wake_repairs FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_ade_release_wake_repairs TO brewmdm_app;
GRANT UPDATE (spent) ON mdm_ade_release_wake_repairs TO brewmdm_app;
