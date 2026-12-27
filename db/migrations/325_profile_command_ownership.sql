-- brewmdm-migration: 325
-- from-digest: 3b9e07933d5098310b73d63e3016bf82d655f68d5a1cf87ced81795cfa2873b1
-- to-digest: 016c71b3eb6cc62dc6b93474734164fcc789d934687c1d86b811aadb2d393ad7
ALTER TABLE mdm_profile_assignments DROP CONSTRAINT mdm_profile_assignments_route_reason_check;
ALTER TABLE mdm_profile_assignments ADD CONSTRAINT mdm_profile_assignments_route_reason_check
    CHECK (route_reason IN (
        'imperative_below_product_floor', 'imperative_capability_unavailable',
        'imperative_generated_target_unavailable', 'declarative_profile_host_unavailable',
        'declarative_eligible', 'imperative_command_owned'
    ));

-- A configuration refusal is not a failed sync command. Bind its safe reason
-- to the apply action, so a new generation cannot inherit it.
ALTER TABLE mdm_profile_route_actions ADD COLUMN declaration_refusal text
    CHECK (declaration_refusal IS NULL OR action = 'declarative_apply');
GRANT UPDATE (declaration_refusal) ON mdm_profile_route_actions TO brewmdm_app;
