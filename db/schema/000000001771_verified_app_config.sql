-- Group coverage crosses from the agent to MDM only on a verified link.
CREATE OR REPLACE FUNCTION public.app_config_still_covered(subject uuid, bundle text) RETURNS boolean
LANGUAGE sql SET search_path = pg_catalog AS $$
    SELECT EXISTS (SELECT 1 FROM public.mdm_app_config_assignments a
        LEFT JOIN public.device_groups g ON g.id=a.group_id
        WHERE a.bundle_identifier=bundle AND a.removed_at IS NULL AND (a.enrolment_id=subject
            OR EXISTS (SELECT 1 FROM public.device_group_enrolment_memberships m
                WHERE m.group_id=g.id AND m.revision=g.current_revision AND m.enrolment_id=subject)
            OR EXISTS (SELECT 1 FROM public.device_group_memberships m
                JOIN public.mdm_agent_device_correlations c ON c.agent_device_id=m.endpoint_id AND c.status='verified'
                JOIN public.mdm_enrolments e ON e.device_channel_id=c.device_channel_id
                WHERE m.group_id=g.id AND m.revision=g.current_revision AND e.id=subject)))
$$;
REVOKE ALL ON FUNCTION public.app_config_still_covered(uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.app_config_still_covered(uuid,text) TO brewmdm_app;
