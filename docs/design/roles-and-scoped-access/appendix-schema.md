---
kind: design
reader: contributor
design_status: approved
---

# Role storage and comparison queries

**Design record, approved.** It describes the release B conversion and the storage rules
for multiple roles, with the release A layout for comparison. For current behaviour, see
[Console identity and access](../../guide/identity/console-access.md).

This appendix belongs to [Roles and scoped access](design.md). Numbers refer to the [implementation plan](design.md#implementation-plan).

These SQL blocks describe the proposed migrations in the `public` schema. Each step runs in one transaction. In step 08 both comparisons and the refusal check precede removal of the old storage. Fresh installations use the same final objects.

| Before | Destination |
| --- | --- |
| users.id | Remains the user key. Also seeds the assignment ID on conversion. Resolve the real assignment ID for all reads and writes in B; new assignments take their own UUIDs. |
| users.role, custom_role_id, role_source, current_role_event_id | Same columns on access_assignments. No role gives zero rows. A null source stays unknown. Keep the event pointer including null after retention. State, removal and identity stay on the person. |
| user_device_group_scopes | limited, set_by_user_id, set_at. Absent means fleet-wide. Show dormant limits on roleless people and Owners separately in A. Discard dormant limits on conversion. |
| user_device_group_scope_groups | Distinct group IDs in access_assignment_groups. Limited with zero groups means zero devices. Deleting groups removes links only. |
| Directory mapping | Keep the composite key from fragment 1198, which supersedes 115. Copy planned scopes to the mapping. Recompute assignment rows in the same transaction on each membership or mapping change. |
| Existing API tokens | Keep scopes. A limits row identifies the new kind. |

## 01 - Additive storage in A

Migration 321 lands this additive storage together with step 14's three additive selected-token tables (`access_token_limits`, `access_token_actions` and `access_token_groups`) and their grants. Those three tables stay unused until step 14 ships.

One confirmed plan per installation. Replace it atomically. Insert a placeholder empty object in the transaction, write mapping choices, then set snapshot from access_snapshot before commit. Compare typed JSON values including planned groups. Normalise timestamps to UTC. Exclude current_role_event_id from the plan since audit retention can clear it. Still copy and compare its live value during conversion. Recheck group eligibility when saving and converting. With any effective limit, confirm the snapshot. Only mappings for limited directory people require a scope choice. Show unaffected mappings as fleet-wide by default. Without any effective limit ignore dormant plans.

```sql
CREATE TABLE access_plan (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 snapshot jsonb NOT NULL CHECK(jsonb_typeof(snapshot)='object'),
 confirmed_by uuid NOT NULL REFERENCES users(id),
 confirmed_at timestamptz NOT NULL CHECK(isfinite(confirmed_at))
);
CREATE TABLE access_plan_mappings (
 singleton boolean NOT NULL DEFAULT true REFERENCES access_plan(singleton) ON DELETE CASCADE,
 connection_id uuid NOT NULL, external_group_id text NOT NULL,
 limited boolean NOT NULL, PRIMARY KEY(connection_id,external_group_id),
 FOREIGN KEY(connection_id,external_group_id) REFERENCES scim_group_role_mappings ON DELETE CASCADE
);
CREATE TABLE access_plan_groups (
 connection_id uuid NOT NULL, external_group_id text NOT NULL,
 group_id uuid NOT NULL REFERENCES device_groups ON DELETE CASCADE,
 PRIMARY KEY(connection_id,external_group_id,group_id),
 FOREIGN KEY(connection_id,external_group_id) REFERENCES access_plan_mappings ON DELETE CASCADE
);
CREATE INDEX access_plan_groups_reverse ON access_plan_groups(group_id);
CREATE VIEW access_before AS
 SELECT u.id user_id,u.role,u.custom_role_id,u.role_source,u.current_role_event_id,
   (s.user_id IS NOT NULL) limited,s.set_by_user_id,s.set_at,
   ARRAY(SELECT g.group_id FROM user_device_group_scope_groups g WHERE g.user_id=s.user_id ORDER BY 1) groups
 FROM users u LEFT JOIN user_device_group_scopes s ON u.id=s.user_id AND u.role<>'owner'
 WHERE u.role IS NOT NULL;
CREATE VIEW access_matches AS
 SELECT s.user_id,s.connection_id,m.external_group_id,m.role,
 dense_rank() OVER(PARTITION BY s.user_id ORDER BY CASE m.role WHEN 'admin' THEN 1 WHEN 'operator' THEN 2 ELSE 3 END) precedence
 FROM scim_identities s JOIN scim_group_memberships gm ON gm.scim_identity_id=s.id AND gm.connection_id=s.connection_id
 JOIN scim_group_role_mappings m ON m.connection_id=gm.connection_id AND m.external_group_id=gm.external_group_id;
CREATE VIEW access_snapshot AS SELECT jsonb_build_object(
 'people',(SELECT jsonb_agg((to_jsonb(b)-ARRAY['current_role_event_id','set_at']) ||
   jsonb_build_object('set_at',b.set_at AT TIME ZONE 'UTC') ORDER BY b.user_id) FROM access_before b
   WHERE limited OR role_source='scim' OR EXISTS(SELECT FROM access_matches m WHERE m.user_id=b.user_id)),
 'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY user_id,connection_id,external_group_id) FROM access_matches m),
 'mappings',(SELECT jsonb_agg((to_jsonb(m)-ARRAY['limited','custom_role_id','created_at','updated_at']) ||
   jsonb_build_object('created_at',m.created_at AT TIME ZONE 'UTC','updated_at',m.updated_at AT TIME ZONE 'UTC')
   ORDER BY connection_id,external_group_id) FROM scim_group_role_mappings m),
 'plans',(SELECT jsonb_agg(to_jsonb(p) ORDER BY connection_id,external_group_id) FROM access_plan_mappings p),
 'groups',(SELECT jsonb_agg(to_jsonb(g) ORDER BY connection_id,external_group_id,group_id) FROM access_plan_groups g)
 ) snapshot;
REVOKE ALL ON access_plan,access_plan_mappings,access_plan_groups,access_before,access_matches,access_snapshot FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE,DELETE ON access_plan,access_plan_mappings,access_plan_groups TO brewmdm_app;
GRANT SELECT ON access_before,access_matches,access_snapshot TO brewmdm_app;
CREATE VIEW access_coverage AS
 SELECT u.id user_id,u.id assignment_id,s.user_id IS NOT NULL limited,g.group_id
 FROM users u LEFT JOIN user_device_group_scopes s ON s.user_id=u.id AND u.role<>'owner'
 LEFT JOIN user_device_group_scope_groups g ON g.user_id=s.user_id
 WHERE u.role IS NOT NULL AND u.state='active' AND u.removed_at IS NULL;
REVOKE ALL ON access_coverage FROM PUBLIC;
GRANT SELECT ON access_coverage TO brewmdm_app;
```

### Scope functions

Go supplies already qualified IDs for one capability alternative. Null token groups mean no additional limit. An empty array admits no device. Selected API tokens can have only fleet-wide issuers, so the group intersection never needs to combine unrelated issuer and token group IDs. System work requires an explicit flag with no person, IDs or token. Missing flags deny. Lists use a semi-join on coverage rows. A pinned group requires explicit coverage and a current check for each member.

```sql
CREATE FUNCTION access_rows(person uuid, ids uuid[], system_job boolean, token_groups uuid[])
RETURNS TABLE(assignment_id uuid,fleet boolean,group_id uuid) LANGUAGE sql STABLE PARALLEL SAFE AS $$
 SELECT a.assignment_id,NOT a.limited AND token_groups IS NULL,coalesce(t.id,a.group_id)
 FROM access_coverage a LEFT JOIN unnest(token_groups) t(id) ON NOT a.limited OR a.group_id=t.id
 WHERE system_job IS FALSE AND a.user_id=person AND a.assignment_id=ANY(ids)
 AND (token_groups IS NULL OR t.id IS NOT NULL) AND (NOT a.limited OR a.group_id IS NOT NULL)
 UNION ALL SELECT NULL::uuid,true,NULL::uuid WHERE system_job IS TRUE AND person IS NULL AND ids IS NULL AND token_groups IS NULL
$$;
REVOKE ALL ON FUNCTION access_rows(person uuid, ids uuid[], system_job boolean, token_groups uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION access_rows(person uuid, ids uuid[], system_job boolean, token_groups uuid[]) TO brewmdm_app;
CREATE FUNCTION access_restricted(person uuid, ids uuid[], system_job boolean, token_groups uuid[])
RETURNS boolean LANGUAGE sql STABLE PARALLEL SAFE AS $$  SELECT NOT EXISTS(SELECT FROM access_rows(person,ids,system_job,token_groups) WHERE fleet)
$$;
REVOKE ALL ON FUNCTION access_restricted(person uuid, ids uuid[], system_job boolean, token_groups uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION access_restricted(person uuid, ids uuid[], system_job boolean, token_groups uuid[]) TO brewmdm_app;
CREATE FUNCTION access_endpoint(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid)
RETURNS boolean LANGUAGE sql STABLE PARALLEL SAFE AS $$
 SELECT target IS NOT NULL AND EXISTS(SELECT FROM access_rows(person,ids,system_job,token_groups) a WHERE fleet OR EXISTS(
 SELECT FROM device_groups g JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
 WHERE g.id=a.group_id AND m.endpoint_id=target))
$$;
REVOKE ALL ON FUNCTION access_endpoint(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION access_endpoint(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid) TO brewmdm_app;
CREATE FUNCTION access_enrolment(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid)
RETURNS boolean LANGUAGE sql STABLE PARALLEL SAFE AS $$
 SELECT target IS NOT NULL AND (EXISTS(SELECT FROM access_rows(person,ids,system_job,token_groups) a WHERE fleet OR EXISTS(
 SELECT FROM device_groups g JOIN device_group_enrolment_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
 WHERE g.id=a.group_id AND m.enrolment_id=target)) OR EXISTS(
 SELECT FROM mdm_enrolments e JOIN mdm_agent_device_correlations c ON c.device_channel_id=e.device_channel_id
 WHERE e.id=target AND c.status='verified' AND access_endpoint(person,ids,system_job,token_groups,c.agent_device_id)))
$$;
REVOKE ALL ON FUNCTION access_enrolment(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION access_enrolment(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid) TO brewmdm_app;
CREATE FUNCTION access_group(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid, pinned bigint)
RETURNS boolean LANGUAGE sql STABLE PARALLEL SAFE AS $$
 SELECT EXISTS(SELECT FROM device_groups g JOIN device_group_revisions r ON r.group_id=g.id AND r.revision=coalesce(pinned,g.current_revision)
 WHERE g.id=target AND EXISTS(SELECT FROM access_rows(person,ids,system_job,token_groups) a WHERE fleet OR a.group_id=target)
 AND NOT EXISTS(SELECT FROM device_group_memberships m WHERE m.group_id=g.id AND m.revision=r.revision AND NOT access_endpoint(person,ids,system_job,token_groups,m.endpoint_id))
 AND NOT EXISTS(SELECT FROM device_group_enrolment_memberships m WHERE m.group_id=g.id AND m.revision=r.revision AND NOT access_enrolment(person,ids,system_job,token_groups,m.enrolment_id)))
$$;
REVOKE ALL ON FUNCTION access_group(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid, pinned bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION access_group(person uuid, ids uuid[], system_job boolean, token_groups uuid[], target uuid, pinned bigint) TO brewmdm_app;
```

### Outcomes and release evidence

Preserve issued receipts. Record one audit row per decision with subject equal to the request ID. The four evidence fields are UUID strings or JSON null. Use null only for an absent credential, approval or system assignment. The target is always present. A release event has no actor or subject. Store one event per release under a unique index. Gains list user IDs and added role or capability names. Plan confirmation names its human Owner. No device credentials or script bodies.

```sql
ALTER TABLE managed_script_run_requests DROP CONSTRAINT managed_script_run_requests_closed_reason_check,
 ADD CHECK(closed_reason IN ('answered','approval-ended','archived','requester-ended','scope-ended','expired'));
ALTER TABLE mdm_package_catalogue_mac_requests DROP CONSTRAINT mdm_package_catalogue_mac_requests_closed_reason_check,
 ADD CHECK(closed_reason IN ('done','script-failed','not-installed','still-installed','changed','expired','credential-ended','scope-ended','offer-ended'));
INSERT INTO audit_event_types VALUES ('access.delivery.decision'),('access.plan.confirmed'),('access.release.gains');
ALTER TABLE audit_events ADD CONSTRAINT access_decision_shape CHECK ((CASE event_type
 WHEN 'access.plan.confirmed' THEN actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NULL AND data='{}'
 WHEN 'access.release.gains' THEN actor_user_id IS NULL AND actor_device_id IS NULL AND subject_id IS NULL
  AND data->>'release' IN ('09','10') AND jsonb_typeof(data->'gains')='array' AND data-ARRAY['release','gains']='{}'
 WHEN 'access.delivery.decision' THEN subject_id IS NOT NULL AND actor_device_id IS NULL
  AND data ?& ARRAY['target','assignment','approval','tokenUse','reason'] AND data-ARRAY['target','assignment','approval','tokenUse','reason']='{}'
  AND jsonb_typeof(data->'target')='string' AND (actor_user_id IS NOT NULL OR data->'assignment'='null')
  AND data->>'reason' IN ('allowed','scope-ended','credential-ended','requester-ended','approval-ended','archived','expired','offer-ended')
 ELSE true END) IS TRUE);
```

## 03 - Custom role vocabulary

Change Grantable and its implications in the same pull request. Preserve all original values.

```sql
ALTER TABLE custom_role_capabilities DROP CONSTRAINT custom_role_capabilities_capability_check,
 ADD CONSTRAINT custom_role_capabilities_capability_check CHECK (capability IN (
'access.read', 'audit.read', 'brew-configuration.manage',
        'brew-configuration.read', 'catalogue.requests.manage', 'catalogue.requests.read',
        'commands.read', 'commands.run', 'conformance.read',
        'custom-attributes.manage', 'custom-attributes.read', 'device-groups.manage',
        'device-groups.read', 'device.destructive', 'endpoint.update.manage',
        'endpoint.update.read', 'fleet.metadata.manage', 'fleet.metadata.read',
        'fleet.metadata.redact', 'fleet.read', 'fleet.ring.manage',
        'fleet.ring.read', 'governance.read', 'mdm.location.read',
        'mdm.lost-mode.manage', 'operations.cancel', 'operations.create',
        'operations.read', 'policy.read', 'reports.manage',
        'reports.read', 'vetted-commands.run', 'vulnerabilities.read',
 'scripts.run','scripts.manage','software.manage','device-secrets.reveal','device.commands.cancel','diagnostics.manage'));
```

## 08 - Stopped conversion in B

Follow the [stopped upgrade procedure](../../guide/self-hosting/upgrade-backup-restore.md#convert-to-role-assignments).
Use the ordinary migration runner. Refuse inside its transaction. Show only the page and remedy in the error.
Resolve names on A as an Owner. The directory projection collapses equal winners, ignores lower roles until 09
and requires equality for unrestricted people too. No plan means all mapping scopes default to fleet-wide.
Reject a limited Admin independently. In A explicitly clear stale plans when their last affected person disappears.
B writers keep at most one assignment per person under the user lock. An empty scope remains a limited
assignment with no group rows; it is not fleet-wide. Owners and Admins are fleet-wide. B leaves the release
gains table empty and reads projections without writes.

```sql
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
```

The following snapshot comparison runs after adding columns. Exclude the two new mapping fields in the A snapshot definition in both releases. Directory choices are valid only while their confirmed inputs match.

For installations with permanently removed people, apply this rule to the conversion below. Keep every limited row in the confirmation requirement and snapshot. Reject the plan if a person in the snapshot was removed after `confirmed_at`. Under the conversion locks, separate rows whose `users.removed_at` is not null before checking limited Admins, computing directory winners or inserting assignments. Preserve their complete `access_before` rows as history only, including empty limits and group IDs. No assignment may belong to a removed person. Include that retained history with `UNION ALL` in `access_after` for both comparisons and verify that it belongs only to removed people. Never change a removed person's state. Disabled people with a null `removed_at` still pass through every ordinary assignment and scope check.

```sql
CREATE TABLE access_removed_history (
 user_id uuid PRIMARY KEY REFERENCES users(id), role text NOT NULL, custom_role_id uuid,
 role_source text, current_role_event_id uuid, limited boolean NOT NULL,
 set_by_user_id uuid, set_at timestamptz, groups uuid[] NOT NULL
);
REVOKE ALL ON access_removed_history FROM PUBLIC, brewmdm_app;
INSERT INTO access_removed_history SELECT b.* FROM access_before b JOIN users u ON u.id=b.user_id
 WHERE u.removed_at IS NOT NULL;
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
 JOIN users u ON u.id=b.user_id WHERE u.removed_at IS NULL AND b.limited AND b.role_source='scim'
 AND w.precedence=1 EXCEPT SELECT connection_id,external_group_id FROM access_plan_mappings)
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
```

### Both comparisons must return zero rows

Use these same expressions in the refusal. EXCEPT ALL catches duplicates. The comparisons include disabled people, source, setter, time and event pointer. A missing directory winner cannot drop a person unnoticed. For a directory account with a stored role but no winner, synchronise on A and confirm again.

```sql
SELECT * FROM access_before EXCEPT ALL SELECT * FROM access_after;
SELECT * FROM access_after EXCEPT ALL SELECT * FROM access_before;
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
```

### Move the database guards before dropping user columns

Release B (migration 323) moves step 10's widened `guard_reader_confirmation` role predicate (`owner` or `admin`) into this migration so step 10 needs no extra database migration; Go continues to restrict reader withdrawal to Owners until step 10 enables full Admin access. Rebind the emergency, first Owner, first use, directory audit and general session guards. Reconcile a directory role by stable assignment ID. Identical roles from different mappings share a row. Keep membership provenance by joining through the original directory keys.

```sql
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
```

## 09 - Multiple roles without a schema change

Reuse the assignment, mapping and release gains tables from B. Preserve the assignment ID
for a surviving directory role when its device groups change. Persist one directory assignment
per matching preset or custom role, with source `scim`. An empty group scope has no group
rows but still has an assignment or mapping row. Count those rows, and mappings with no
members, when checking custom role references. Lock the role when adding, moving or checking
references for retirement.

The [startup transaction](appendix-interfaces.md#request-contracts) commits reconciled
assignments, audit and the `09` completion record together. The completion record, not an
audit row or the schema digest, tells later starts that the release ran.

## 10 - Reader withdrawal

Only the role predicate changes. Keep the session or agent use, freshness and receipt checks. This trigger update lands in release B's migration (migration 323) rather than a separate migration; Go keeps reader withdrawal restricted to Owners until step 10 enables full Admin access.

```sql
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
```

## 14 - Selected API actions

These three additive tables, their index and their grants land in migration 321 alongside step 01 and stay unused until step 14 ships. Write the parent, nonempty action set and groups atomically. Existing scope rows remain mandatory for legacy tokens. New selected tokens use only the following tables for authority. Treat mixed storage or no actions as invalid. Revocation uses api_tokens and keeps evidence.

```sql
CREATE TABLE access_token_limits (
 token_id uuid PRIMARY KEY REFERENCES api_tokens(id) ON DELETE CASCADE, limited boolean NOT NULL
);
CREATE TABLE access_token_actions (
 token_id uuid NOT NULL REFERENCES access_token_limits ON DELETE CASCADE,
 action text NOT NULL CHECK(action IN ('fleet:read','policy:read','vulnerabilities:read','scripts:read','scripts:run','packages:read','packages:install')),
 PRIMARY KEY(token_id,action)
);
CREATE TABLE access_token_groups (
 token_id uuid NOT NULL REFERENCES access_token_limits ON DELETE CASCADE,
 group_id uuid NOT NULL REFERENCES device_groups ON DELETE CASCADE,PRIMARY KEY(token_id,group_id)
);
CREATE INDEX access_token_group_refs ON access_token_groups(group_id,token_id);
REVOKE ALL ON access_token_limits,access_token_actions,access_token_groups FROM PUBLIC;
GRANT SELECT,INSERT ON access_token_limits,access_token_actions,access_token_groups TO brewmdm_app;
```
