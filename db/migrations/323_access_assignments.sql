-- brewmdm-migration: 323
-- from-digest: 18fb9843eceb77acaa95aadd97529130cae0fc9ca51d77f4061261ebb8d9a47f
-- to-digest: 4d7b088943039dfe15f4e569bc30df82204b3b3606b70907611fe6b9055bdd06
-- All writers are stopped. Neither the role conversion nor the ledger can
-- commit if the confirmed inputs or the resulting effective access differ.
LOCK TABLE users,scim_identities,scim_group_memberships,scim_group_role_mappings,access_plan,
 access_plan_mappings,access_plan_groups,user_device_group_scopes,user_device_group_scope_groups,device_groups,device_group_revisions IN ACCESS EXCLUSIVE MODE;

CREATE TABLE access_release_gains (
 release text PRIMARY KEY CHECK(release IN ('09','10')),
 gains jsonb NOT NULL CHECK(jsonb_typeof(gains)='array'),
 applied_at timestamptz NOT NULL CHECK(isfinite(applied_at))
);
REVOKE ALL ON access_release_gains FROM PUBLIC;
GRANT SELECT,INSERT ON access_release_gains TO brewmdm_app;

CREATE TABLE access_assignments (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL REFERENCES users(id),
 role text NOT NULL CHECK(role IN ('owner','admin','operator','auditor','custom')),
 custom_role_id uuid REFERENCES custom_roles(id), CHECK((role='custom')=(custom_role_id IS NOT NULL)),
 role_source text CHECK(role_source IN ('local','scim','jit','emergency')),
 current_role_event_id uuid UNIQUE REFERENCES audit_events(id) ON DELETE SET NULL,
 limited boolean NOT NULL, set_by_user_id uuid REFERENCES users(id), set_at timestamptz CHECK(isfinite(set_at)),
 CHECK((set_by_user_id IS NULL)=(set_at IS NULL)), CHECK(NOT limited OR role NOT IN ('owner','admin')),
 CHECK(role_source IS DISTINCT FROM 'emergency' OR role='owner'),
 CHECK(role_source IS DISTINCT FROM 'scim' OR role<>'owner'),
 UNIQUE NULLS NOT DISTINCT(user_id,role,custom_role_id,role_source)
);
CREATE INDEX access_custom_refs ON access_assignments(custom_role_id) WHERE custom_role_id IS NOT NULL;
CREATE TABLE access_assignment_groups (
 assignment_id uuid NOT NULL REFERENCES access_assignments(id) ON DELETE CASCADE,
 group_id uuid NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE, PRIMARY KEY(assignment_id,group_id)
);
CREATE INDEX access_group_refs ON access_assignment_groups(group_id,assignment_id);

ALTER TABLE scim_group_role_mappings ADD COLUMN limited boolean NOT NULL DEFAULT false,
 ADD COLUMN custom_role_id uuid REFERENCES custom_roles(id),
 DROP CONSTRAINT scim_group_role_mappings_role_check,
 ADD CHECK(role IN ('admin','operator','auditor','custom') AND (role='custom')=(custom_role_id IS NOT NULL)
 AND (role<>'admin' OR NOT limited));
CREATE INDEX access_mapping_custom_refs ON scim_group_role_mappings(custom_role_id) WHERE custom_role_id IS NOT NULL;
CREATE TABLE access_mapping_groups (
 connection_id uuid NOT NULL,external_group_id text NOT NULL,
 group_id uuid NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
 PRIMARY KEY(connection_id,external_group_id,group_id),
 FOREIGN KEY(connection_id,external_group_id) REFERENCES scim_group_role_mappings ON DELETE CASCADE
);
CREATE INDEX access_mapping_refs ON access_mapping_groups(group_id);
REVOKE ALL ON access_assignments,access_assignment_groups,access_mapping_groups FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE,DELETE ON access_assignments TO brewmdm_app;
GRANT SELECT,INSERT,DELETE ON access_assignment_groups,access_mapping_groups TO brewmdm_app;

-- A permanent removal cannot confer authority. Freeze the complete historical
-- rows, even where retention later clears the underlying evidence or group.
CREATE TABLE access_removed_history (
    user_id uuid PRIMARY KEY REFERENCES users(id), role text NOT NULL, custom_role_id uuid,
    role_source text, current_role_event_id uuid, limited boolean NOT NULL,
    set_by_user_id uuid, set_at timestamptz, groups uuid[] NOT NULL
);
REVOKE ALL ON access_removed_history FROM PUBLIC, brewmdm_app;
INSERT INTO access_removed_history SELECT b.* FROM access_before b JOIN users u ON u.id=b.user_id
 WHERE u.removed_at IS NOT NULL;

-- Removal is not part of A's snapshot. Check it against the confirmation
-- time separately, including unrestricted people represented in the plan.
DO $$
BEGIN
 IF EXISTS(SELECT FROM access_before b JOIN users u ON u.id=b.user_id
           WHERE u.removed_at IS NULL AND b.limited AND b.role='admin')
 OR (EXISTS(SELECT FROM access_before WHERE limited) AND
 (NOT EXISTS(SELECT FROM access_plan p CROSS JOIN access_snapshot s WHERE p.snapshot=s.snapshot)
 OR EXISTS(SELECT FROM access_plan p JOIN users u ON u.removed_at > p.confirmed_at
           WHERE p.snapshot->'people' @> jsonb_build_array(jsonb_build_object('user_id',u.id))
              OR p.snapshot->'members' @> jsonb_build_array(jsonb_build_object('user_id',u.id)))
 OR EXISTS(SELECT connection_id,external_group_id FROM access_matches w JOIN access_before b USING(user_id)
 JOIN users u ON u.id=b.user_id WHERE u.removed_at IS NULL AND b.limited AND b.role_source='scim' AND w.precedence=1 EXCEPT SELECT connection_id,external_group_id FROM access_plan_mappings)
 OR EXISTS(SELECT FROM access_plan_groups x JOIN access_plan_mappings p USING(connection_id,external_group_id)
           WHERE NOT p.limited)
 OR EXISTS(SELECT FROM (
     SELECT group_id FROM access_plan_groups
     UNION SELECT unnest(b.groups) FROM access_before b JOIN users u ON u.id=b.user_id WHERE u.removed_at IS NULL
 ) x JOIN device_groups d ON d.id=x.group_id
 LEFT JOIN device_group_revisions r ON r.group_id=d.id AND r.revision=d.current_revision
 WHERE r.protected_target_eligible IS NOT TRUE)
 OR EXISTS(SELECT FROM access_plan_mappings p JOIN scim_group_role_mappings m USING(connection_id,external_group_id) WHERE p.limited AND m.role='admin')))
 THEN RAISE EXCEPTION 'Return to release A, People and roles > Upgrade access. Resolve limited Admins and confirm current mapping scopes.'; END IF;
END $$;

UPDATE scim_group_role_mappings m SET limited=p.limited FROM access_plan_mappings p
 WHERE m.connection_id=p.connection_id AND m.external_group_id=p.external_group_id
 AND EXISTS(SELECT FROM access_before WHERE limited);
INSERT INTO access_mapping_groups SELECT g.* FROM access_plan_groups g JOIN scim_group_role_mappings m USING(connection_id,external_group_id) WHERE m.limited;

CREATE VIEW access_winners AS
 SELECT w.user_id,w.role,bool_and(m.limited) limited,
 CASE WHEN bool_and(m.limited) THEN coalesce(array_agg(DISTINCT g.group_id ORDER BY g.group_id)
 FILTER(WHERE g.group_id IS NOT NULL),'{}'::uuid[]) ELSE '{}'::uuid[] END groups
 FROM access_matches w JOIN scim_group_role_mappings m USING(connection_id,external_group_id)
 LEFT JOIN access_mapping_groups g USING(connection_id,external_group_id)
 JOIN users u ON u.id=w.user_id
 WHERE u.removed_at IS NULL AND w.precedence=1 GROUP BY w.user_id,w.role;
INSERT INTO access_assignments(id,user_id,role,custom_role_id,role_source,current_role_event_id,limited,set_by_user_id,set_at)
 SELECT b.user_id,b.user_id,b.role,b.custom_role_id,b.role_source,b.current_role_event_id,
 CASE WHEN b.role_source='scim' THEN w.limited ELSE b.limited END,b.set_by_user_id,b.set_at
 FROM access_before b JOIN users u ON u.id=b.user_id LEFT JOIN access_winners w ON w.user_id=b.user_id AND w.role=b.role
 WHERE u.removed_at IS NULL AND (b.role_source IS DISTINCT FROM 'scim' OR w.user_id IS NOT NULL);
INSERT INTO access_assignment_groups
 SELECT a.id,unnest(CASE WHEN a.role_source='scim' THEN w.groups ELSE b.groups END)
 FROM access_assignments a JOIN access_before b USING(user_id) LEFT JOIN access_winners w USING(user_id);
CREATE VIEW access_after AS
 SELECT a.user_id,a.role,a.custom_role_id,a.role_source,a.current_role_event_id,a.limited,a.set_by_user_id,a.set_at,
 ARRAY(SELECT group_id FROM access_assignment_groups WHERE assignment_id=a.id ORDER BY 1) groups FROM access_assignments a
 UNION ALL SELECT * FROM access_removed_history;

DO $$
BEGIN
 IF EXISTS(SELECT FROM access_removed_history h JOIN users u ON u.id=h.user_id WHERE u.removed_at IS NULL)
 OR EXISTS(SELECT FROM access_assignments a JOIN users u ON u.id=a.user_id WHERE u.removed_at IS NOT NULL)
 OR EXISTS(SELECT * FROM access_before EXCEPT ALL SELECT * FROM access_after)
 OR EXISTS(SELECT * FROM access_after EXCEPT ALL SELECT * FROM access_before)
 THEN RAISE EXCEPTION 'Return to release A, People and roles > Upgrade access. Reconcile directory roles and scopes, then confirm again.'; END IF;
END $$;
DROP VIEW access_after,access_winners,access_snapshot;
DROP VIEW access_before,access_matches;
DROP TABLE access_plan_groups,access_plan_mappings,access_plan;
CREATE OR REPLACE VIEW access_coverage AS
 SELECT a.user_id,a.id assignment_id,a.limited,g.group_id FROM access_assignments a
 JOIN users u ON u.id=a.user_id LEFT JOIN access_assignment_groups g ON g.assignment_id=a.id
 WHERE u.state='active' AND u.removed_at IS NULL;
DROP FUNCTION device_scope_admits_endpoint(uuid,uuid),device_scope_admits_enrolment(uuid,uuid),device_scope_restricts(uuid);
DROP TABLE user_device_group_scope_groups,user_device_group_scopes;

-- Rebind every guard before removing the person-level role columns.
DROP TRIGGER users_reserved_emergency ON users;
DROP TRIGGER current_role_event ON users;
DROP TRIGGER oidc_first_owner_other_assignment ON users;
CREATE TRIGGER users_reserved_emergency BEFORE UPDATE ON users FOR EACH ROW
 WHEN (OLD.state IS DISTINCT FROM NEW.state OR OLD.disabled_at IS DISTINCT FROM NEW.disabled_at)
 EXECUTE FUNCTION refuse_reserved_emergency_identity_change();
CREATE FUNCTION protect_assignment() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF current_setting('brewmdm.oidc_emergency_writer',true) IS DISTINCT FROM 'on' AND EXISTS(
 SELECT FROM public.oidc_emergency_selectors WHERE protected_user_id IN
 (CASE WHEN TG_OP<>'INSERT' THEN OLD.user_id END,CASE WHEN TG_OP<>'DELETE' THEN NEW.user_id END))
 THEN RAISE EXCEPTION 'protected emergency assignment' USING ERRCODE='23514'; END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION protect_assignment() FROM PUBLIC;
CREATE TRIGGER access_emergency BEFORE INSERT OR DELETE OR UPDATE OF role,role_source,user_id,custom_role_id,limited ON access_assignments
 FOR EACH ROW EXECUTE FUNCTION protect_assignment();
CREATE TRIGGER oidc_first_owner_other_assignment AFTER INSERT OR UPDATE OF role,role_source ON access_assignments
 FOR EACH ROW WHEN (NEW.role='owner' AND NEW.role_source IS DISTINCT FROM 'emergency')
 EXECUTE FUNCTION close_oidc_first_owner_on_assignment();
CREATE OR REPLACE FUNCTION public.guard_current_role_event() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.audit_events a
        WHERE a.id=NEW.current_role_event_id AND a.event_type='user.role-assigned' AND a.subject_id=NEW.user_id
          AND NEW.role_source=CASE WHEN a.data->>'source'='directory' THEN 'scim' ELSE 'local' END
          AND ((NEW.role='custom' AND a.data->>'customRoleId'=NEW.custom_role_id::text)
              OR a.data->>'preset'=NEW.role)
          AND (a.data->>'pendingUserId'=NEW.user_id::text OR EXISTS (SELECT 1 FROM public.oidc_identities i
              WHERE i.user_id=NEW.user_id AND i.id::text=a.data->>'identityId' AND i.connection_id::text=a.data->>'connectionId'))) THEN
        RAISE EXCEPTION 'assignment does not match the user and role' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER current_role_event BEFORE INSERT OR UPDATE OF user_id,role,custom_role_id,role_source,current_role_event_id ON access_assignments
 FOR EACH ROW WHEN (NEW.current_role_event_id IS NOT NULL) EXECUTE FUNCTION guard_current_role_event();
CREATE OR REPLACE FUNCTION public.guard_role_evidence() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE
    payload jsonb := NEW.data;
    key text;
BEGIN
    IF NEW.subject_id IS NULL OR NEW.actor_device_id IS NOT NULL OR NOT isfinite(NEW.occurred_at)
       OR jsonb_typeof(payload)<>'object' THEN
        RAISE EXCEPTION 'invalid role evidence' USING ERRCODE='23514';
    END IF;
    FOREACH key IN ARRAY ARRAY['connectionId','identityId','pendingUserId','customRoleId','agentUseId','assignmentEventId'] LOOP
        IF payload ? key AND (jsonb_typeof(payload->key)<>'string'
            OR (payload->>key) COLLATE "C" !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            OR payload->>key='00000000-0000-0000-0000-000000000000') THEN
            RAISE EXCEPTION 'invalid role evidence key' USING ERRCODE='23514';
        END IF;
    END LOOP;
    IF NEW.event_type='user.role-assigned' THEN
        IF (payload - ARRAY['source','connectionId','identityId','pendingUserId','preset','customRoleId','agentUseId']='{}'::jsonb
            AND payload ? 'connectionId' AND (payload ? 'identityId')<>(payload ? 'pendingUserId')
            AND (payload ? 'preset')<>(payload ? 'customRoleId')
            AND (NOT payload ? 'preset' OR payload->>'preset' IN ('owner','admin','operator','auditor'))
            AND ((payload->>'source'='directory' AND NEW.actor_user_id IS NULL AND NOT payload ? 'agentUseId')
                OR (payload->>'source' IN ('explicit','edit') AND NEW.actor_user_id IS NOT NULL))
            AND (NOT payload ? 'pendingUserId' OR payload->>'pendingUserId'=NEW.subject_id::text)
            AND (NOT payload ? 'agentUseId' OR EXISTS (
                SELECT 1 FROM public.api_token_audit_events e JOIN public.api_tokens t ON t.id=e.actor_token_id
                WHERE e.id=(payload->>'agentUseId')::uuid AND e.operation='use' AND t.created_by_user_id=NEW.actor_user_id))) IS NOT TRUE THEN
            RAISE EXCEPTION 'invalid role assignment' USING ERRCODE='23514';
        END IF;
    ELSIF NEW.actor_user_id IS DISTINCT FROM NEW.subject_id
       OR payload - ARRAY['assignmentEventId','identityId']<>'{}'::jsonb
       OR NOT EXISTS (
        SELECT 1 FROM public.users u JOIN public.access_assignments x ON x.user_id=u.id JOIN public.audit_events a ON a.id=x.current_role_event_id
        JOIN public.oidc_identities i ON i.user_id=u.id AND i.state='active'
        JOIN public.oidc_connections c ON c.id=i.connection_id AND c.state='active'
        WHERE u.id=NEW.subject_id AND u.state='active' AND u.removed_at IS NULL
          AND a.id=(payload->>'assignmentEventId')::uuid AND a.occurred_at<=NEW.occurred_at
          AND i.id=(payload->>'identityId')::uuid AND i.connection_id::text=a.data->>'connectionId'
          AND (a.data->>'identityId'=i.id::text OR a.data->>'pendingUserId'=u.id::text)
        FOR UPDATE OF u) THEN
        RAISE EXCEPTION 'first use requires the current assignment and identity' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE OR REPLACE FUNCTION refuse_roleless_general_session() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.access_assignments WHERE user_id=NEW.user_id) THEN
        RAISE EXCEPTION 'a user with no console role cannot hold a general session' USING ERRCODE = 'check_violation', CONSTRAINT = 'sessions_user_role_check';
    END IF;
    RETURN NEW;
END;
$$;
CREATE OR REPLACE FUNCTION validate_scim_audit_event_role() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF NEW.event_type = 'scim.group-mapping.set' THEN
  IF NOT EXISTS (SELECT 1 FROM public.scim_group_role_mappings WHERE role = NEW.data->>'role') THEN
   RAISE EXCEPTION 'SCIM audit role is not a mapped role' USING ERRCODE = 'check_violation', CONSTRAINT = 'audit_events_scim_role';
  END IF;
 ELSIF NEW.data ? 'role' THEN
  IF NOT EXISTS (SELECT 1 FROM public.access_assignments WHERE user_id = NEW.subject_id AND role = NEW.data->>'role') THEN
   RAISE EXCEPTION 'SCIM audit role is not the subject role' USING ERRCODE = 'check_violation', CONSTRAINT = 'audit_events_scim_role';
  END IF;
 ELSIF NOT EXISTS (SELECT 1 FROM public.users WHERE id = NEW.subject_id AND NOT EXISTS(SELECT FROM public.access_assignments WHERE user_id=NEW.subject_id)) THEN
  RAISE EXCEPTION 'SCIM audit role removal but the subject holds a role' USING ERRCODE = 'check_violation', CONSTRAINT = 'audit_events_scim_role';
 END IF;
 RETURN NEW;
END;
$$;
CREATE OR REPLACE FUNCTION public.guard_reader_confirmation() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    withdrawal CONSTANT text[] := ARRAY['reader_withdrawn_at','reader_withdrawal_digest','reader_withdrawal_fingerprint',
        'reader_withdrawal_owner_user_id','reader_withdrawal_session_id','reader_withdrawal_agent_use_id'];
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.reader_withdrawn_at IS NULL THEN RETURN NEW; END IF;
    ELSIF NEW.reader_occurrence_id IS NULL AND OLD.reader_occurrence_id IS NULL
        AND (NEW.claim_id,NEW.receipt_id,NEW.idempotency_digest) IS NOT DISTINCT FROM (OLD.claim_id,OLD.receipt_id,OLD.idempotency_digest) THEN
        RETURN NEW;
    ELSIF OLD.reader_occurrence_id IS NOT NULL AND OLD.reader_withdrawn_at IS NULL
        AND NEW.reader_withdrawn_at IS NOT NULL AND NEW.reader_withdrawal_digest IS NOT NULL
        AND (to_jsonb(NEW) - withdrawal) = (to_jsonb(OLD) - withdrawal)
        AND EXISTS (SELECT FROM public.users u JOIN public.access_assignments a ON a.user_id=u.id WHERE u.id = NEW.reader_withdrawal_owner_user_id AND a.role IN ('owner','admin') AND u.state = 'active')
        AND (EXISTS (SELECT FROM public.sessions s WHERE s.id = NEW.reader_withdrawal_session_id
                AND s.user_id = NEW.reader_withdrawal_owner_user_id AND s.scope = 'general' AND s.revoked_at IS NULL
                AND s.idle_expires_at > clock_timestamp() AND s.absolute_expires_at > clock_timestamp())
            OR EXISTS (SELECT FROM public.api_token_audit_events e JOIN public.api_tokens a ON a.id = e.actor_token_id
                JOIN public.api_token_scopes s ON s.token_id = a.id AND s.scope = 'agent:operations'
                WHERE e.id = NEW.reader_withdrawal_agent_use_id AND e.actor_kind = 'api-token' AND e.operation = 'use'
                  AND e.actor_user_id = NEW.reader_withdrawal_owner_user_id AND e.subject_token_id = a.id
                  AND a.created_by_user_id = e.actor_user_id AND a.revoked_at IS NULL AND a.expires_at > clock_timestamp()
                  AND e.request_operation = 'POST /api/v1/device-enrollment/claims/{claimId}/approve')) THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'invalid reader confirmation or withdrawal' USING ERRCODE = '23514';
END;
$$;
ALTER TABLE users DROP COLUMN role,DROP COLUMN custom_role_id,DROP COLUMN role_source,DROP COLUMN current_role_event_id;

-- A limited assignment may cover no devices. Keep [] distinct from fleet-wide null.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_device_scope_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_device_scope_check CHECK (
    event_type <> 'access.user.device-scope.changed' OR (
        actor_user_id IS NOT NULL
        AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_device_id IS NULL
        AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND subject_id <> actor_user_id
        AND jsonb_typeof(data) = 'object'
        AND data ?& ARRAY['schemaVersion', 'deviceGroupIds']
        AND data - ARRAY['schemaVersion', 'deviceGroupIds'] = '{}'::jsonb
        AND data -> 'schemaVersion' = '1'::jsonb
        AND (jsonb_typeof(data -> 'deviceGroupIds') = 'null' OR (
            jsonb_typeof(data -> 'deviceGroupIds') = 'array'
            AND NOT jsonb_path_exists(data -> 'deviceGroupIds',
                '$[*] ? (@.type() != "string" || !(@ like_regex "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))')
        ))
    ) IS TRUE
) NOT VALID;

-- Store the authoriser independently of audit retention. Only a unique retained
-- decision for this exact choice establishes consent. Otherwise renewal is due.
ALTER TABLE mdm_package_catalogue_items ADD COLUMN curated_authorised_by_user_id uuid REFERENCES users(id),
    ADD CHECK (curated_authorised_by_user_id IS NULL OR curated_title_id IS NOT NULL);
GRANT UPDATE (curated_authorised_by_user_id) ON mdm_package_catalogue_items TO brewmdm_app;
WITH consent AS (
    SELECT i.id, (array_agg(a.actor_user_id))[1] AS actor
    FROM mdm_package_catalogue_items i JOIN audit_events a ON a.subject_id=i.id
    WHERE a.event_type='mdm.package-catalogue.curated-policy-changed'
      AND a.data->>'policy'='follow-latest' AND a.data->>'itemId'=i.id::text
      AND a.data->>'curatedTitleId'=i.curated_title_id
      AND a.data->>'policyChangeId'=i.curated_policy_change_id::text
    GROUP BY i.id HAVING count(*)=1
)
UPDATE mdm_package_catalogue_items i SET curated_authorised_by_user_id=c.actor
FROM consent c JOIN users u ON u.id=c.actor WHERE i.id=c.id;

INSERT INTO audit_event_types(event_type) VALUES ('mdm.package-catalogue.scheduled-stage');
ALTER TABLE audit_events ADD CONSTRAINT audit_events_scheduled_stage_check CHECK (
    event_type <> 'mdm.package-catalogue.scheduled-stage' OR (
        actor_user_id IS NOT NULL AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data)='object' AND data->'schemaVersion'='1'::jsonb
        AND data->>'itemId'=subject_id::text
        AND jsonb_typeof(data->'curatedTitleId')='string' AND octet_length(data->>'curatedTitleId')<=64
        AND (data->>'curatedTitleId') COLLATE "C" ~ '^[a-z0-9]+(-[a-z0-9]+)*$'
        AND (data->>'policyChangeId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND data->>'policyChangeId'<>'00000000-0000-0000-0000-000000000000'
        AND (data->>'previousRevisionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND data->>'previousRevisionId'<>'00000000-0000-0000-0000-000000000000'
        AND CASE WHEN data ? 'reason' THEN
            data - ARRAY['schemaVersion','itemId','curatedTitleId','policyChangeId','previousRevisionId','reason']='{}'::jsonb
            AND data->>'reason' IN ('source-unavailable','source-address','unsupported')
        ELSE
            data - ARRAY['schemaVersion','itemId','curatedTitleId','policyChangeId','previousRevisionId','revisionId','packageSha256']='{}'::jsonb
            AND (data->>'revisionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND data->>'revisionId'<>'00000000-0000-0000-0000-000000000000'
            AND data->>'revisionId'<>data->>'previousRevisionId'
            AND jsonb_typeof(data->'packageSha256')='string'
            AND (data->>'packageSha256') COLLATE "C" ~ '^[0-9a-f]{64}$'
        END
    ) IS TRUE
);
