-- brewmdm-migration: 078
-- from-digest: 878b69a1abfa6484c79216e01ace5cd78986890ba37701909a3fd8ec6c9c058c
-- to-digest: 44375d35519335d6cbdf18fecf769c679e786d1c05030b985b8c3a359feb66fc
-- One clear-set definition for the credential trigger and all token writers.
-- The first writer observation precedes credential locks; its later NOWAIT
-- recheck observes the locked OLD token and covers any intervening activation
-- or token-row change without ever waiting behind the credential prefix.
CREATE FUNCTION mdm_ade_eligibility_clear_set(
 previous_token public.mdm_instance_credentials,
 next_kind text, next_reference text, next_server text, next_org text
) RETURNS TABLE(enrolment_id uuid)
LANGUAGE sql STABLE SET search_path=pg_catalog AS $$
 SELECT enrolment.id
 FROM public.mdm_enrolments enrolment
 JOIN public.mdm_ade_enrolment_bridges bridge ON bridge.actual_enrolment_id=enrolment.id
 JOIN public.mdm_ade_profile_provenance origin ON origin.challenge_sha256=bridge.challenge_sha256
 WHERE bridge.state='active' AND enrolment.ade
   AND (NOT COALESCE(next_kind='ade-token'
       AND (previous_token).secret_reference=next_reference
       AND (previous_token).server_uuid=next_server
       AND (previous_token).org_id=next_org, false)
     OR (origin.server_id, origin.credential_reference)
        IS DISTINCT FROM (next_server COLLATE "C", next_reference));
$$;
REVOKE ALL ON FUNCTION mdm_ade_eligibility_clear_set(public.mdm_instance_credentials,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_ade_eligibility_clear_set(public.mdm_instance_credentials,text,text,text,text) TO brewmdm_app;

CREATE OR REPLACE FUNCTION clear_mdm_ade_eligibility_on_credential_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  UPDATE public.mdm_enrolments enrolment SET ade=false
  WHERE enrolment.id IN (SELECT enrolment_id FROM public.mdm_ade_eligibility_clear_set(OLD,NULL,NULL,NULL,NULL));
 ELSE
  UPDATE public.mdm_enrolments enrolment SET ade=false
  WHERE enrolment.id IN (SELECT enrolment_id FROM public.mdm_ade_eligibility_clear_set(OLD,NEW.credential_kind,NEW.secret_reference,NEW.server_uuid,NEW.org_id));
 END IF;
 RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION clear_mdm_ade_eligibility_on_credential_change() FROM PUBLIC;
