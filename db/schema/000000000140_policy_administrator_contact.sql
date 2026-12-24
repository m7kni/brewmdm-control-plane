CREATE TABLE policy_administrator_contacts (
    baseline_revision bigint PRIMARY KEY,
    email text NOT NULL
);

REVOKE ALL ON policy_administrator_contacts FROM PUBLIC;
GRANT SELECT, INSERT ON policy_administrator_contacts TO brewmdm_app;
