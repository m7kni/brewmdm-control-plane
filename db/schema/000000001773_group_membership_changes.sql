-- The caller supplies the full roster for each revision. First compute
-- the departures as a set, even when the planner has no row estimate for
-- this group. Only open spans from an earlier revision can be closed.
CREATE OR REPLACE FUNCTION public.end_device_group_memberships(p_group uuid, p_revision bigint, p_endpoints uuid[], p_enrolments uuid[]) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
BEGIN
    IF p_revision IS DISTINCT FROM (SELECT max(revision) FROM public.device_group_revisions WHERE group_id = p_group) THEN
        RAISE EXCEPTION 'only the newest revision of a group may end a membership' USING ERRCODE = 'invalid_parameter_value';
    END IF;
    UPDATE public.device_group_membership_spans AS span SET removed_revision = p_revision
    WHERE span.group_id = p_group AND span.removed_revision = 9223372036854775807 AND span.added_revision < p_revision
      AND span.endpoint_id = ANY(ARRAY(
          SELECT endpoint_id FROM public.device_group_membership_spans
          WHERE group_id = p_group AND removed_revision = 9223372036854775807
          EXCEPT SELECT unnest(p_endpoints)
      ));
    UPDATE public.device_group_enrolment_membership_spans AS span SET removed_revision = p_revision
    WHERE span.group_id = p_group AND span.removed_revision = 9223372036854775807 AND span.added_revision < p_revision
      AND span.enrolment_id = ANY(ARRAY(
          SELECT enrolment_id FROM public.device_group_enrolment_membership_spans
          WHERE group_id = p_group AND removed_revision = 9223372036854775807
          EXCEPT SELECT unnest(p_enrolments)
      ));
END;
$$;
