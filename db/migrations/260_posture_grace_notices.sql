-- brewmdm-migration: 260
-- from-digest: cccf81f6126b2a98f11111b096aed648af39d78be5825134e0d6eab09d6d50cb
-- to-digest: 5b68bbcd03e56393fd53286ddcffc84c2192f0136a484bb0318f7ffc97092e4b
-- Existing revisions and notices retain their original behaviour and authorship.
ALTER TABLE public.compliance_check_policy_revisions
    ADD COLUMN notify_user_during_grace boolean NOT NULL DEFAULT false;
-- Do not rewrite open predecessor episodes or grant them a notice. Require
-- a database-generated identity on every newly accepted episode.
ALTER TABLE public.posture_grace_starts ADD COLUMN episode_id uuid;
ALTER TABLE public.posture_grace_starts
    ALTER COLUMN episode_id SET DEFAULT gen_random_uuid(),
    ADD CONSTRAINT posture_grace_starts_episode_present CHECK (episode_id IS NOT NULL) NOT VALID;
CREATE UNIQUE INDEX posture_grace_starts_episode_key
    ON public.posture_grace_starts (episode_id) WHERE episode_id IS NOT NULL;

ALTER TABLE public.device_messages
    ALTER COLUMN created_by_user_id DROP NOT NULL,
    ADD COLUMN author_kind text NOT NULL DEFAULT 'account',
    ADD CONSTRAINT device_messages_author_check CHECK (
        (author_kind = 'account' AND created_by_user_id IS NOT NULL)
        OR (author_kind = 'posture-grace' AND created_by_user_id IS NULL
            AND created_by_session_id IS NULL AND target_kind = 'device'));

-- Scope lives on the recipient, including when the notice is no longer live.
-- No foreign key to the episode: recovery must not erase notice history.
ALTER TABLE public.device_message_recipients
    ADD COLUMN grace_episode_id uuid,
    ADD COLUMN grace_enrolment_id uuid,
    ADD COLUMN grace_authentication_generation uuid,
    ADD COLUMN grace_correlation_epoch uuid,
    ADD COLUMN grace_assignment_id uuid,
    ADD COLUMN grace_policy_id uuid,
    ADD COLUMN grace_policy_revision integer,
    ADD COLUMN grace_revoked boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT device_message_recipients_grace_scope_check CHECK (
        (num_nonnulls(grace_episode_id, grace_enrolment_id, grace_authentication_generation,
                      grace_correlation_epoch, grace_assignment_id, grace_policy_id, grace_policy_revision) = 0 AND NOT grace_revoked)
        OR (num_nonnulls(grace_episode_id, grace_enrolment_id, grace_authentication_generation,
                        grace_correlation_epoch, grace_assignment_id, grace_policy_id, grace_policy_revision) = 7
            AND grace_policy_revision > 0));
CREATE UNIQUE INDEX device_message_recipients_grace_episode_key
    ON public.device_message_recipients (grace_episode_id) WHERE grace_episode_id IS NOT NULL;
CREATE INDEX device_message_recipients_live_grace_enrolment_idx
    ON public.device_message_recipients (grace_enrolment_id) WHERE grace_episode_id IS NOT NULL AND NOT grace_revoked;
CREATE INDEX device_message_recipients_live_grace_assignment_idx
    ON public.device_message_recipients (grace_assignment_id) WHERE grace_episode_id IS NOT NULL AND NOT grace_revoked;

GRANT SELECT (author_kind), INSERT (author_kind) ON public.device_messages TO brewmdm_app;
GRANT SELECT (grace_episode_id, grace_enrolment_id, grace_authentication_generation,
              grace_correlation_epoch, grace_assignment_id, grace_policy_id, grace_policy_revision, grace_revoked),
      INSERT (grace_episode_id, grace_enrolment_id, grace_authentication_generation,
              grace_correlation_epoch, grace_assignment_id, grace_policy_id, grace_policy_revision),
      UPDATE (grace_revoked) ON public.device_message_recipients TO brewmdm_app;

-- The application may retire a scope, not reactivate it.
CREATE FUNCTION public.refuse_grace_notice_reactivation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    RAISE EXCEPTION 'grace notice scope is retired' USING ERRCODE = '23514';
END;
$$;
REVOKE ALL ON FUNCTION public.refuse_grace_notice_reactivation() FROM PUBLIC;
CREATE TRIGGER grace_notice_scope_is_terminal BEFORE UPDATE OF grace_revoked ON public.device_message_recipients
    FOR EACH ROW WHEN (OLD.grace_revoked AND NOT NEW.grace_revoked)
    EXECUTE FUNCTION public.refuse_grace_notice_reactivation();

-- Directory identities can become active again without changing an assignment
-- interval. Retire notices at the actual loss, even if it was never polled.
CREATE FUNCTION public.revoke_directory_grace_notices() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    identities uuid[];
BEGIN
    CASE TG_TABLE_NAME
        WHEN 'scim_identities' THEN identities := ARRAY[OLD.oidc_identity_id];
        WHEN 'oidc_identities' THEN identities := ARRAY[OLD.id];
        WHEN 'users' THEN
            SELECT array_agg(id) INTO identities FROM public.oidc_identities WHERE user_id=OLD.id;
        WHEN 'oidc_connections' THEN
            SELECT array_agg(id) INTO identities FROM public.oidc_identities WHERE connection_id=OLD.id;
    END CASE;
    UPDATE public.device_message_recipients recipient SET grace_revoked = true
    FROM public.device_directory_assignments assignment
    WHERE assignment.oidc_identity_id = ANY(identities)
      AND recipient.grace_assignment_id = assignment.id
      AND recipient.grace_episode_id IS NOT NULL AND NOT recipient.grace_revoked;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION public.revoke_directory_grace_notices() FROM PUBLIC;
CREATE TRIGGER scim_revoke_grace_notices AFTER UPDATE OF active ON public.scim_identities
    FOR EACH ROW WHEN (OLD.active AND NOT NEW.active)
    EXECUTE FUNCTION public.revoke_directory_grace_notices();
CREATE TRIGGER oidc_identity_revoke_grace_notices AFTER UPDATE OF state ON public.oidc_identities
    FOR EACH ROW WHEN (OLD.state = 'active' AND NEW.state <> 'active')
    EXECUTE FUNCTION public.revoke_directory_grace_notices();
CREATE TRIGGER oidc_connection_revoke_grace_notices AFTER UPDATE OF state ON public.oidc_connections
    FOR EACH ROW WHEN (OLD.state = 'active' AND NEW.state <> 'active')
    EXECUTE FUNCTION public.revoke_directory_grace_notices();
CREATE TRIGGER account_revoke_grace_notices AFTER UPDATE OF state ON public.users
    FOR EACH ROW WHEN (OLD.state = 'active' AND NEW.state <> 'active')
    EXECUTE FUNCTION public.revoke_directory_grace_notices();

-- The correlation epoch catches a move of the original row. A second strong
-- link can instead invalidate the original without touching that row.
CREATE FUNCTION public.revoke_ambiguous_grace_notices() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.mdm_agent_device_correlations other
               WHERE other.agent_device_id=NEW.agent_device_id AND other.id<>NEW.id
                 AND other.status IN ('verified','high')) THEN
        UPDATE public.device_message_recipients SET grace_revoked = true
        WHERE device_id=NEW.agent_device_id AND grace_episode_id IS NOT NULL AND NOT grace_revoked;
    END IF;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION public.revoke_ambiguous_grace_notices() FROM PUBLIC;
CREATE TRIGGER ambiguity_revokes_grace_notices
    AFTER INSERT OR UPDATE OF agent_device_id, status ON public.mdm_agent_device_correlations
    FOR EACH ROW WHEN (NEW.agent_device_id IS NOT NULL AND NEW.status IN ('verified','high'))
    EXECUTE FUNCTION public.revoke_ambiguous_grace_notices();
