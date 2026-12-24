-- brewmdm-migration: 155
-- from-digest: 7423a1589aad3ac095aeca5286a2220186afd292a85d843df67d285cdc492e25
-- to-digest: 9bb2f196bcbb032371166f56f7ac67433b4705f2d771ece6bf4babeee3e314ee

-- A directory user whose groups map to no console role holds no role (#1589).
--
-- users.role becomes nullable: NULL means no console authority. users_role_check
-- already admits NULL (a CHECK passes on NULL), so only the custom-role
-- biconditional is restated to compare NULL as "not custom". Every Owner
-- predicate compares role to a literal and is unchanged. A user with no role
-- stays active, so the employee enrolment flow is unaffected, but it can hold
-- no general session: the application resolves no principal for it and the
-- trigger below refuses the row that would let one in.
ALTER TABLE users ALTER COLUMN role DROP NOT NULL;
ALTER TABLE users
    DROP CONSTRAINT users_custom_role_check,
    ADD CONSTRAINT users_custom_role_check CHECK ((role IS NOT DISTINCT FROM 'custom') = (custom_role_id IS NOT NULL));

CREATE FUNCTION refuse_roleless_general_session() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.users WHERE id = NEW.user_id AND role IS NOT NULL) THEN
        RAISE EXCEPTION 'a user with no console role cannot hold a general session' USING ERRCODE = 'check_violation', CONSTRAINT = 'sessions_user_role_check';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION refuse_roleless_general_session() FROM PUBLIC;
CREATE TRIGGER sessions_refuse_roleless_user BEFORE INSERT ON sessions FOR EACH ROW WHEN (NEW.scope = 'general') EXECUTE FUNCTION refuse_roleless_general_session();

-- A SCIM role-change event that removes the role carries only the credential
-- id: data.role is absent. The trigger then requires the subject to hold no
-- role now, as it requires a named role to be the subject's role otherwise.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_scim_provisioning_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_scim_provisioning_check CHECK (
    CASE
        WHEN event_type NOT IN ('scim.credential.rotated', 'scim.group-mapping.set', 'scim.user.deactivated', 'scim.user.reactivated', 'scim.user.role-changed') THEN true
        WHEN jsonb_typeof(data) <> 'object' THEN false
        ELSE (
            actor_device_id IS NULL
            AND CASE event_type
                WHEN 'scim.credential.rotated' THEN
                    actor_user_id IS NOT NULL AND subject_id IS NOT NULL AND data = '{}'::jsonb
                WHEN 'scim.group-mapping.set' THEN
                    actor_user_id IS NOT NULL AND subject_id IS NULL
                    AND data ? 'role' AND data - 'role' = '{}'::jsonb
                    AND jsonb_typeof(data->'role') = 'string'
                WHEN 'scim.user.role-changed' THEN
                    actor_user_id IS NULL AND subject_id IS NOT NULL
                    AND data ? 'scimCredentialId' AND data - ARRAY['role', 'scimCredentialId'] = '{}'::jsonb
                    AND (NOT data ? 'role' OR jsonb_typeof(data->'role') = 'string')
                    AND jsonb_typeof(data->'scimCredentialId') = 'string'
                    AND CASE WHEN (data->>'scimCredentialId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                        THEN ((data->>'scimCredentialId')::uuid)::text = data->>'scimCredentialId' AND (data->>'scimCredentialId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
                        ELSE false
                    END
                WHEN 'scim.user.deactivated' THEN
                    actor_user_id IS NULL AND subject_id IS NOT NULL
                    AND data ? 'scimCredentialId' AND data - 'scimCredentialId' = '{}'::jsonb
                    AND jsonb_typeof(data->'scimCredentialId') = 'string'
                    AND CASE WHEN (data->>'scimCredentialId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                        THEN ((data->>'scimCredentialId')::uuid)::text = data->>'scimCredentialId' AND (data->>'scimCredentialId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
                        ELSE false
                    END
                WHEN 'scim.user.reactivated' THEN
                    actor_user_id IS NULL AND subject_id IS NOT NULL
                    AND data ? 'scimCredentialId' AND data - 'scimCredentialId' = '{}'::jsonb
                    AND jsonb_typeof(data->'scimCredentialId') = 'string'
                    AND CASE WHEN (data->>'scimCredentialId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                        THEN ((data->>'scimCredentialId')::uuid)::text = data->>'scimCredentialId' AND (data->>'scimCredentialId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
                        ELSE false
                    END
                ELSE false
            END
        ) IS TRUE
    END
) NOT VALID;

CREATE OR REPLACE FUNCTION validate_scim_audit_event_role() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF NEW.event_type = 'scim.group-mapping.set' THEN
  IF NOT EXISTS (SELECT 1 FROM public.scim_group_role_mappings WHERE role = NEW.data->>'role') THEN
   RAISE EXCEPTION 'SCIM audit role is not a mapped role' USING ERRCODE = 'check_violation', CONSTRAINT = 'audit_events_scim_role';
  END IF;
 ELSIF NEW.data ? 'role' THEN
  IF NOT EXISTS (SELECT 1 FROM public.users WHERE id = NEW.subject_id AND role = NEW.data->>'role') THEN
   RAISE EXCEPTION 'SCIM audit role is not the subject role' USING ERRCODE = 'check_violation', CONSTRAINT = 'audit_events_scim_role';
  END IF;
 ELSIF NOT EXISTS (SELECT 1 FROM public.users WHERE id = NEW.subject_id AND role IS NULL) THEN
  RAISE EXCEPTION 'SCIM audit role removal but the subject holds a role' USING ERRCODE = 'check_violation', CONSTRAINT = 'audit_events_scim_role';
 END IF;
 RETURN NEW;
END;
$$;

-- One-off reconciliation of the fallback the previous recompute wrote. A
-- SCIM-provisioned user who is not an Owner and belongs to no mapped group
-- held the least-privileged role; none is the rule now, so they lose it, their
-- sessions and every API token or agent grant they minted, as a recompute does.
-- It acts only when a SCIM credential exists to attribute the revocations to,
-- which every SCIM-provisioned user implies. Before this step no user has a
-- NULL role, so the users that hold none afterwards are exactly these. Each
-- statement is a no-op on a rerun.
UPDATE users SET role = NULL, custom_role_id = NULL
WHERE role IS NOT NULL AND role <> 'owner'
  AND EXISTS (SELECT 1 FROM scim_bearer_credentials)
  AND EXISTS (SELECT 1 FROM scim_identities AS identity WHERE identity.user_id = users.id)
  AND NOT EXISTS (
      SELECT 1 FROM scim_identities AS identity
      JOIN scim_group_memberships AS membership ON membership.scim_identity_id = identity.id
      JOIN scim_group_role_mappings AS mapping ON mapping.external_group_id = membership.external_group_id
      WHERE identity.user_id = users.id);

UPDATE sessions SET revoked_at = clock_timestamp()
WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE role IS NULL);

WITH credential AS (
    SELECT id FROM scim_bearer_credentials ORDER BY created_at DESC, id DESC LIMIT 1
), revoked AS (
    UPDATE api_tokens SET revoked_at = clock_timestamp(), revoked_by_scim_credential_id = (SELECT id FROM credential)
    WHERE revoked_at IS NULL AND created_by_user_id IN (SELECT id FROM users WHERE role IS NULL)
    RETURNING id, revoked_at
)
INSERT INTO api_token_audit_events (id, operation, actor_kind, actor_scim_credential_id, subject_token_id, scopes, occurred_at)
SELECT gen_random_uuid(), 'revoke', 'scim-credential', (SELECT id FROM credential), revoked.id,
       ARRAY(SELECT scope FROM api_token_scopes WHERE token_id = revoked.id ORDER BY scope), revoked.revoked_at
FROM revoked;

WITH credential AS (
    SELECT id FROM scim_bearer_credentials ORDER BY created_at DESC, id DESC LIMIT 1
), recorded AS (
    INSERT INTO audit_events (id, event_type, subject_id, occurred_at, data)
    SELECT gen_random_uuid(), 'scim.user.role-changed', users.id, clock_timestamp(),
           jsonb_build_object('scimCredentialId', (SELECT id FROM credential)::text)
    FROM users
    WHERE users.role IS NULL
      AND EXISTS (SELECT 1 FROM scim_identities AS identity WHERE identity.user_id = users.id)
      AND NOT EXISTS (SELECT 1 FROM audit_events AS earlier WHERE earlier.event_type = 'scim.user.role-changed'
                      AND earlier.subject_id = users.id AND NOT earlier.data ? 'role')
    RETURNING id, occurred_at
)
INSERT INTO outbox_events (topic, payload, created_at, available_at)
SELECT 'audit.event-recorded', jsonb_build_object('auditEventId', recorded.id::text), recorded.occurred_at, recorded.occurred_at
FROM recorded;
