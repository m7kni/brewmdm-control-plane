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
