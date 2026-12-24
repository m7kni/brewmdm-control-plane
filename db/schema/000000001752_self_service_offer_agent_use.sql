-- An offer without approval names who made it: a person's browser session, or the
-- use of an agent credential, which has its issuing Owner's authority.
ALTER TABLE public.mdm_self_service_offers
    ADD COLUMN created_by_agent_use_id uuid REFERENCES public.api_token_audit_events (id),
    DROP CONSTRAINT mdm_self_service_offers_unattended_check,
    ADD CONSTRAINT mdm_self_service_offers_unattended_check
    CHECK (approval = 'required' OR (version_policy = 'fixed' AND num_nonnulls(created_by_session_id, created_by_agent_use_id) = 1)),
    ADD CONSTRAINT mdm_self_service_offers_creator_check
    CHECK (num_nonnulls(created_by_session_id, created_by_agent_use_id) <= 1);
