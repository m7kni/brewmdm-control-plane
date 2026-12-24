-- brewmdm-migration: 217
-- from-digest: d389d0e00941e7fbc4cc36ea941ce2277767c74585d22538ecf3ff798ee57950
-- to-digest: 8aeb34af04a228b3024385407f8da3df7bd84549da32cbeb72484f202db11a22

-- A challenge can record the active Mac enrolment at issuance. A signed
-- completion may record contact only while both coordinates still match.
ALTER TABLE device_authentication_challenges
    ADD COLUMN setup_enrolment_id uuid,
    ADD COLUMN setup_authentication_generation uuid,
    ADD CONSTRAINT device_authentication_challenges_setup_binding_check
        CHECK (num_nonnulls(setup_enrolment_id, setup_authentication_generation) IN (0, 2)
            AND (setup_enrolment_id IS NULL OR purpose = 'device-session'));
-- The challenge issuer sets these on its new row in the issuance transaction.
GRANT UPDATE (setup_enrolment_id, setup_authentication_generation)
    ON device_authentication_challenges TO brewmdm_app;

CREATE TABLE mdm_setup_agent_contacts (
    endpoint_id uuid PRIMARY KEY REFERENCES managed_endpoints(id) ON DELETE CASCADE,
    enrolment_id uuid NOT NULL,
    authentication_generation uuid NOT NULL,
    contacted_at timestamptz NOT NULL
);
REVOKE ALL ON mdm_setup_agent_contacts FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON mdm_setup_agent_contacts TO brewmdm_app;

-- These are historical coordinates, not references that pin an enrolment.
-- Existing rows have no setup binding, and no receipt or refetch fills it in.
ALTER TABLE policy_delivery_records
    ADD COLUMN setup_enrolment_id uuid,
    ADD COLUMN setup_authentication_generation uuid,
    ADD CONSTRAINT policy_delivery_records_setup_binding_check
        CHECK (num_nonnulls(setup_enrolment_id, setup_authentication_generation) IN (0, 2));

ALTER TABLE policy_application_acknowledgements
    ADD COLUMN setup_enrolment_id uuid,
    ADD COLUMN setup_authentication_generation uuid,
    ADD CONSTRAINT policy_application_acknowledgements_setup_binding_check
        CHECK (num_nonnulls(setup_enrolment_id, setup_authentication_generation) IN (0, 2)
            AND (setup_enrolment_id IS NULL OR outcome = 'applied'));
