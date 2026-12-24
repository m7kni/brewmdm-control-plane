-- brewmdm-migration: 289
-- from-digest: 3765c49858de341dbbc7b988e515e7c7a6f7a67ab6e2da4b11d8e12940b72c55
-- to-digest: f5d41f162c32716a92c651e4f6c336b0fc914c30c1228aa6884f5f04f30ada8a
-- #244, #4139: a Mac's reader pair rests on one of two proofs. Either an Owner
-- confirmed which enrolled Mac the agent runs on, or automatic agent rollout
-- sent that agent's single-use token to exactly this MDM enrolment and
-- generation. A token no delivery sent proves neither. A delivery whose token a
-- second device key presented does not count, because either key could be the
-- Mac's. Both proofs need the same live enrolment and verified link.
CREATE OR REPLACE FUNCTION public.reader_pair_matches(endpoint uuid, enrolment uuid, generation uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT EXISTS (SELECT 1 FROM public.managed_endpoints m
        JOIN public.mdm_enrolments e ON e.id=enrolment AND e.enabled AND NOT e.checked_out
            AND e.enrolment_type='device' AND e.user_channel_id IS NULL
        JOIN public.mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=generation
        JOIN public.mdm_agent_device_correlations c ON c.device_channel_id=d.device_channel_id
            AND c.agent_device_id=m.id AND c.status='verified'
        JOIN public.mdm_enrolment_validation_target target ON target.enrolment_id=e.id AND target.platform='macos'
        JOIN public.mdm_activation_lock_authentications w ON w.device_channel_id=d.device_channel_id AND w.authentication_generation=d.authentication_generation
        JOIN public.mdm_issued_access_rights rights ON rights.enrolment_id=e.id
        WHERE m.id=endpoint AND m.status='active' AND m.platform='macos'
          AND (EXISTS (SELECT 1 FROM public.device_reader_associations a
                JOIN public.device_enrollment_approvals approval ON approval.claim_id=a.claim_id
                    AND approval.reader_occurrence_id=a.occurrence_id AND approval.reader_withdrawn_at IS NULL
                JOIN public.brewmdm_instance_identity i ON i.instance_id=a.instance_id
                WHERE a.device_id=m.id AND a.enrolment_id=e.id AND a.authentication_generation=d.authentication_generation)
            OR EXISTS (SELECT 1 FROM public.preauthorized_enrollment_authorization_uses used
                JOIN public.preauthorized_enrollment_authorizations token ON token.id=used.authorization_id
                JOIN public.mdm_agent_rollout_deliveries delivery ON delivery.id=token.managed_delivery_id
                WHERE used.id=m.enrollment_authorization_use_id AND delivery.endpoint_id=m.id AND delivery.state='enrolled'
                  AND delivery.contested_at IS NULL AND delivery.enrolment_id=e.id
                  AND delivery.authentication_generation=d.authentication_generation))
          AND NOT EXISTS (SELECT 1 FROM public.mdm_retirement_enrolments r WHERE r.enrolment_id=e.id
              AND NOT EXISTS (SELECT 1 FROM public.mdm_device_channel_reinstatements b WHERE b.retirement_id=r.retirement_id))
          AND NOT EXISTS (SELECT 1 FROM public.mdm_agent_device_correlations other WHERE other.agent_device_id=m.id
              AND other.id<>c.id AND other.status IN ('verified','high')))
$$;
