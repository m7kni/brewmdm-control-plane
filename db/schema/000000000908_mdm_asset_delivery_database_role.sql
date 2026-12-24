-- The asset service authorises and reads a declared asset in one SELECT-only
-- transaction. Its credentials must not inherit the control-plane's mutation
-- authority. Fresh installations create this role in the PostgreSQL init
-- contract; existing deployments provision its password before this grant is
-- applied.
REVOKE ALL ON SCHEMA public FROM brewmdm_mdm_assets;
GRANT USAGE ON SCHEMA public TO brewmdm_mdm_assets;
GRANT SELECT ON mdm_scep_identities,
    mdm_certificate_auth_associations,
    mdm_enrolments,
    mdm_enrolment_declarative_state,
    mdm_declaration_assignments,
    mdm_declarations,
    mdm_declaration_assets TO brewmdm_mdm_assets;
