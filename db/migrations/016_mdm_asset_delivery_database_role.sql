-- brewmdm-migration: 016
-- from-digest: 059b3410d75d035ed19255df025a25657ef288fa2af4bba2e4097a1626d9f742
-- to-digest: 89b8d61d9d0ea0ee5b457ecfbcfaa051e9c282a23ff7836e9e5c2a79bfd9379b
-- The dedicated LOGIN role is created with its password by the fresh-install
-- PostgreSQL init contract. An existing deployment must have the role and its
-- separately authorised password provisioned before this migration runs; this
-- step deliberately carries neither credential material nor role creation.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM brewmdm_mdm_assets;
GRANT USAGE ON SCHEMA public TO brewmdm_mdm_assets;
GRANT SELECT ON mdm_scep_identities,
    mdm_certificate_auth_associations,
    mdm_enrolments,
    mdm_enrolment_declarative_state,
    mdm_declaration_assignments,
    mdm_declarations,
    mdm_declaration_assets TO brewmdm_mdm_assets;
