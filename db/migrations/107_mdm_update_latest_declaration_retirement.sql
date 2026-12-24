-- brewmdm-migration: 107
-- from-digest: a8b6bad82d9928e35c6ccf776954ba750afe9f865e4f7a7aea0818725c04a4ef
-- to-digest: 873859889574b5c59085dcbb6e3d5d01ab113ade4b68bfac9fafceef0b5aca14

-- Retirement of superseded enforce-latest declarations (BMC-0447).
--
-- Each enforce-latest prepare reuses the group's existing declaration when it
-- already carries the accepted target, and creates one only for a new target.
-- A prepared declaration that a later prepare superseded before it was ever
-- published is then dead weight: no link references it, no cohort revision has
-- carried it, and no device holds it. retire_mdm_update_latest_declarations
-- removes such declarations of one cohort role, at most p_limit per call (the
-- caller passes cleanupItems from api/cohort-limits.v1.json).
--
-- A declaration any cohort revision has ever named is kept, whether or not it
-- is still delivered: the retained publication history refers to it, and an
-- orphaned one stays withdrawable by an Owner. So is one that any other row
-- refers to: the candidate scan names every table with a foreign key to
-- mdm_declarations or mdm_declaration_revisions (links, assignments, assets,
-- layer revisions, agent package deliveries, profile assignments, profile
-- deliveries, profile route actions and profile command ownership). The only
-- rows the delete cascades to are the declaration's own revisions. A schema
-- test pins that exact set of foreign keys to this list, so a new referencing
-- table (a CASCADE one above all) fails the test before it can be deleted
-- silently. A restricting reference that somehow escapes the scan refuses the
-- delete, and that candidate is skipped.
--
-- Declaration revisions stay append-only. The one exception is the cascade of
-- this function's own delete: it names the declaration it is retiring in a
-- transaction-local setting that the revision guard admits. The application
-- role holds no DELETE on declarations or revisions, so it cannot reach that
-- path except through this function.
--
-- When there is a candidate, the function takes ROW EXCLUSIVE on
-- mdm_declarations, a cohort source, before the scan it deletes from:
-- a publication holding the source fence finishes first (and its revisions are
-- then visible to the candidate scan), and one that has not yet reached the
-- fence is refused there. Retiring writes no audit event, as creating one does
-- not.

CREATE OR REPLACE FUNCTION mdm_declaration_revision_reject_mutation()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('brewmdm.retiring_declaration', true) = OLD.declaration_id::text THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'mdm declaration revisions are append-only';
END;
$$;

CREATE FUNCTION retire_mdm_update_latest_declarations(p_role text, p_limit integer)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
    candidate uuid;
    retired integer := 0;
BEGIN
    IF p_role IS NULL OR p_role NOT IN ('laptop', 'server') OR p_limit IS NULL OR p_limit < 1 THEN
        RAISE EXCEPTION 'invalid enforce-latest declaration retirement request' USING ERRCODE = '22023';
    END IF;
    -- Nothing to retire takes no lock, so a prepare with nothing superseded
    -- never refuses a concurrent publication at its fence.
    IF NOT EXISTS (
        SELECT 1
        FROM public.mdm_declarations d
        WHERE starts_with(d.identifier, 'com.brewmdm.update-latest.' || p_role || '.')
          AND d.declaration_type = 'com.apple.configuration.softwareupdate.enforcement.specific'
          AND NOT EXISTS (SELECT 1 FROM public.mdm_update_latest_group_links l WHERE l.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_assignments a WHERE a.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_assets x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_cohort_desired_revisions r WHERE r.body->>'declarationId' = d.id::text)
          AND NOT EXISTS (
              SELECT 1 FROM public.mdm_layer_assignment_revisions lr
              JOIN public.mdm_declaration_revisions dr ON dr.id = lr.declaration_revision_id
              WHERE dr.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_agent_package_deliveries x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_assignments x WHERE x.profile_declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_deliveries x WHERE x.profile_declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_route_actions x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_command_ownership x WHERE x.declaration_id = d.id)
    ) THEN
        RETURN 0;
    END IF;
    LOCK TABLE public.mdm_declarations IN ROW EXCLUSIVE MODE;
    FOR candidate IN
        SELECT d.id
        FROM public.mdm_declarations d
        WHERE starts_with(d.identifier, 'com.brewmdm.update-latest.' || p_role || '.')
          AND d.declaration_type = 'com.apple.configuration.softwareupdate.enforcement.specific'
          AND NOT EXISTS (SELECT 1 FROM public.mdm_update_latest_group_links l WHERE l.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_assignments a WHERE a.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_assets x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_cohort_desired_revisions r WHERE r.body->>'declarationId' = d.id::text)
          AND NOT EXISTS (
              SELECT 1 FROM public.mdm_layer_assignment_revisions lr
              JOIN public.mdm_declaration_revisions dr ON dr.id = lr.declaration_revision_id
              WHERE dr.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_agent_package_deliveries x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_assignments x WHERE x.profile_declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_deliveries x WHERE x.profile_declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_route_actions x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_command_ownership x WHERE x.declaration_id = d.id)
        ORDER BY d.created_at, d.id
        LIMIT p_limit
        FOR UPDATE OF d SKIP LOCKED
    LOOP
        BEGIN
            PERFORM set_config('brewmdm.retiring_declaration', candidate::text, true);
            DELETE FROM public.mdm_declarations WHERE id = candidate;
            retired := retired + 1;
        EXCEPTION WHEN foreign_key_violation OR restrict_violation THEN
            NULL;
        END;
    END LOOP;
    PERFORM set_config('brewmdm.retiring_declaration', '', true);
    RETURN retired;
END;
$$;

REVOKE ALL ON FUNCTION retire_mdm_update_latest_declarations(text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION retire_mdm_update_latest_declarations(text, integer) TO brewmdm_app;
